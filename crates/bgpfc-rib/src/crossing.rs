//! Between the table of a VRF and that of the VPNs, which are the tables of different RIBs: what
//! a `l3vpn` protocol of a file in BIRD's language does.
//!
//! Implements: RFC 4364 §4.3.1 (a VRF takes the routes with one of its Import Targets, and its
//! own have all of its Export Targets), §4.2 (the Route Distinguisher that makes a route of the
//! VRF one of the VPNs).
//!
//! The best route to each destination crosses, once export policy has had its say, and is one of
//! our own on the other side ([`LocalSource::Crossed`]), where import policy sees it. It goes
//! there with the way that its packets have: next hops are not looked for again, which only the
//! table that it is from can do. The RIBs know nothing of each other: what crosses is an
//! [`Output::Crossed`] of one, for the owner of the other to give to [`Rib::take_crossed`].

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Safi};
use bgpfc_wire::vpn::{self, RouteDistinguisher, RouteTarget};

use crate::attrs::{Forward, PathAttrs};
use crate::fec::Labeling;
use crate::local::LocalSource;
use crate::multipath::{Hops, Weighted};
use crate::nexthop::Hop;
use crate::store::Route;
use crate::{Output, Policies as _, Rib, Sessions, Sink, Verdict};

/// Which routes a VRF takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Targets {
    /// All.
    All,
    /// Those with a Route Target from the first to the second of any of these, both included,
    /// in their order as numbers.
    Within(Vec<(u64, u64)>),
}

impl Targets {
    /// Time: O(c t), c the communities, t the targets.
    fn have(&self, communities: &[ExtendedCommunity]) -> bool {
        match self {
            Targets::All => true,
            Targets::Within(ranges) => communities.iter().any(|c| {
                let c = u64::from_be_bytes(c.0);
                ranges.iter().any(|(from, to)| (*from..=*to).contains(&c))
            }),
        }
    }
}

/// Into which table routes go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Into {
    /// That of the VPNs.
    Vpn {
        /// What makes a prefix of the VRF one of the VPNs.
        rd: RouteDistinguisher,
        /// The Route Targets that they get, in the place of any that they have.
        export: Vec<ExtendedCommunity>,
        /// The interface of the VRF, which packets for a route go into that names no router.
        vrf: Option<String>,
    },
    /// That of a VRF.
    Vrf {
        /// Which it takes.
        import: Targets,
    },
}

/// One direction of a protocol between two tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crossing {
    /// What the protocol is called, by which it is known when others come and go.
    pub name: Arc<str>,
    /// The protocol, by its number among the sources of the configuration
    /// ([`Extra::source`](crate::Extra)).
    pub source: u16,
    /// Of the routes of this family.
    pub family: AddressFamily,
    /// Where they go.
    pub into: Into,
}

/// A route on its way, or that there is none any more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crossed {
    /// What the protocol is called that it goes through.
    pub through: Arc<str>,
    /// The family there.
    pub family: AddressFamily,
    /// The destination there, as [`vpn::labeled_key`] has one of a VPN.
    pub to: Prefix,
    /// The distinguisher that is with the destination, or was.
    pub rd: RouteDistinguisher,
    /// The attributes that it has there before import policy.
    pub route: Option<Box<PathAttrs>>,
}

/// What of a table crosses.
#[derive(Debug, Default)]
pub(crate) struct Crossings {
    all: Vec<Crossing>,
    /// The destinations whose route is on the other side, by the place of the crossing.
    there: HashSet<(usize, Prefix)>,
    /// The number that a route has here which came through a protocol with a distinguisher.
    numbers: HashMap<(Arc<str>, RouteDistinguisher), u32>,
}

impl Crossings {
    /// Whether routes of `family` cross.
    ///
    /// Time: O(c), c the crossings.
    pub(crate) fn has(&self, family: AddressFamily) -> bool {
        self.all.iter().any(|c| c.family == family)
    }

    /// The number of what came through the protocol `name` with `rd`.
    ///
    /// Time: O(1).
    fn number(&mut self, name: Arc<str>, rd: RouteDistinguisher) -> u32 {
        // invariant: fewer than 2^32 VRFs.
        let next = u32::try_from(self.numbers.len() + 1).unwrap_or(u32::MAX);
        *self.numbers.entry((name, rd)).or_insert(next)
    }
}

/// `family` on the other side of `into`.
fn other(family: AddressFamily, into: &Into) -> AddressFamily {
    let safi = match into {
        Into::Vpn { .. } => Safi::Unknown(vpn::VPN),
        Into::Vrf { .. } => Safi::Unicast,
    };
    AddressFamily { safi, ..family }
}

impl Sessions {
    /// Have `new`, now the best route to `prefix`, cross, or what was on the other side go.
    ///
    /// Time: O(c), c the crossings, and what policy takes for each that takes the route.
    pub(crate) fn cross(
        &mut self,
        (family, prefix): (AddressFamily, Prefix),
        new: Option<&Route>,
        out: &mut impl Sink,
    ) {
        for at in 0..self.crossings.all.len() {
            if self.crossings.all[at].family != family {
                continue;
            }
            let Some((rd, to)) = self.on_the_other_side((family, prefix), at) else {
                continue;
            };
            let route = new.and_then(|r| self.crossed((family, prefix), r, at));
            let is_news = if route.is_some() {
                self.crossings.there.insert((at, prefix));
                true
            } else {
                self.crossings.there.remove(&(at, prefix))
            };
            if is_news {
                let c = &self.crossings.all[at];
                out.put(Output::Crossed(Box::new(Crossed {
                    through: Arc::clone(&c.name),
                    family: other(family, &c.into),
                    to,
                    rd,
                    route: route.map(Box::new),
                })));
            }
        }
    }

    /// What `prefix` of `family` is through the crossing at `at`, and with which distinguisher.
    fn on_the_other_side(
        &self,
        (family, prefix): (AddressFamily, Prefix),
        at: usize,
    ) -> Option<(RouteDistinguisher, Prefix)> {
        match &self.crossings.all[at].into {
            Into::Vpn { rd, .. } => Some((*rd, prefix)),
            Into::Vrf { .. } => {
                let (_, key) = self.cx.names.key(prefix)?;
                let (rd, prefix) = vpn::labeled_parts(key, family.afi, true)?;
                Some((rd?, prefix))
            }
        }
    }

    /// The attributes that `r`, the best route to `prefix`, has on the other side of the crossing
    /// at `at`, if it goes there.
    fn crossed(
        &self,
        (family, prefix): (AddressFamily, Prefix),
        r: &Route,
        at: usize,
    ) -> Option<PathAttrs> {
        let c = &self.crossings.all[at];
        let from = self.peer(r.peer).info.addr;
        let extra = r.attrs.extra();
        let is_crossed = LocalSource::of(from) == Some(LocalSource::Crossed);
        // It is back where it came from.
        if is_crossed && extra.and_then(|e| e.source) == Some(c.source) {
            return None;
        }
        if let Into::Vrf { import } = &c.into {
            let all: Vec<_> = r.attrs.ext_communities().collect();
            if !import.have(&all) {
                return None;
            }
        }
        self.say_way(&*self.cx.policies, prefix, &r.attrs);
        let to = (family, self.cx.names.subject(prefix));
        let verdict = (self.cx.policies).crosses(c.source, from, to, &r.attrs, r.effective_rov());
        let mut attrs = match verdict {
            Verdict::Reject => return None,
            Verdict::Accept => r.attrs.unpack(),
            Verdict::Modified(a) => *a,
        };
        let from = match extra.and_then(|e| e.from) {
            Some(first) => Some(first),
            None => LocalSource::of(from).is_none().then_some(from),
        };
        let cost = self.nexthops.cost_of(&r.attrs);
        let cost = match &c.into {
            Into::Vpn { .. } => None,
            Into::Vrf { .. } => {
                let is_looked_for = matches!(r.attrs.forward(), Forward::NextHop | Forward::Loose);
                (extra.and_then(|e| e.cost)).or(is_looked_for.then_some(cost))
            }
        };
        let hops = multipath_of(self, r);
        self.go_by(&mut attrs, hops, &c.into);
        if let Into::Vpn { export, .. } = &c.into {
            let own = attrs.ext_communities.iter().copied();
            let own = own.filter(|c| RouteTarget::of(*c).is_none());
            attrs.ext_communities = own.chain(export.iter().copied()).collect();
        }
        attrs.nlri_rest = Box::default();
        attrs.signed = None;
        let extra = attrs.extra.get_or_insert_default();
        extra.source = Some(c.source);
        extra.preference = None;
        extra.label = Labeling::default();
        (extra.from, extra.cost) = (from, cost);
        attrs.normalise();
        Some(attrs)
    }

    /// Have `attrs` go by `hops`, or by what `into` has in their place.
    fn go_by(&self, attrs: &mut PathAttrs, hops: Option<Hops>, into: &Into) {
        let hops: Arc<[Weighted]> = match hops {
            None => Arc::default(),
            Some(Hops::One(hop)) => [Weighted { hop, weight: 1 }].into(),
            Some(Hops::Several(all)) => all,
        };
        let names_no_router = |w: &Weighted| w.hop.is_link() || w.hop.is_discard();
        let vrf = match into {
            Into::Vpn { vrf, .. } if hops.is_empty() || hops.iter().any(names_no_router) => {
                vrf.as_deref().and_then(|v| self.nexthops.link_to(v))
            }
            _ => None,
        };
        let hops = vrf.map_or(hops, |hop| [Weighted { hop, weight: 1 }].into());
        // There is no such address.
        attrs.next_hop = NextHop::Ipv4(Ipv4Addr::UNSPECIFIED);
        let drops = match hops.first() {
            None => Some(Hop::UNREACHABLE),
            Some(w) => Some(w.hop).filter(Hop::is_discard),
        };
        let extra = attrs.extra.get_or_insert_default();
        if let Some(IpAddr::V4(how)) = drops.map(|h| h.gateway) {
            attrs.next_hop = NextHop::Ipv4(how);
            attrs.marks.forward = Forward::Discard;
            extra.hops = None;
        } else {
            attrs.marks.forward = Forward::Hops;
            extra.hops = Some(hops);
        }
    }
}

/// Where `r` goes, whichever way it is known.
fn multipath_of(s: &Sessions, r: &Route) -> Option<Hops> {
    let hop = || s.nexthops.current_hop(r.next_hop()).map(Hops::One);
    crate::multipath::came_with(&r.attrs).or_else(hop)
}

impl Rib {
    /// Have routes cross as `crossings` say from now on: all those that do go to the other side
    /// again, as after a change of policy.
    ///
    /// Time: O(n c), n the destinations of their families, c the crossings.
    pub fn set_crossings(&mut self, crossings: Vec<Crossing>, out: &mut impl Sink) {
        let old = std::mem::take(&mut self.s.crossings);
        self.s.crossings.numbers = old.numbers;
        // What has gone to the other side is still named as it was.
        self.s.crossings.all.clone_from(&old.all);
        // Those of a protocol that is there no longer go.
        for (at, prefix) in old.there {
            let c = &old.all[at];
            let now = crossings
                .iter()
                .position(|n| (&n.name, n.family) == (&c.name, c.family));
            let same_name = |n: usize| match (&crossings[n].into, &c.into) {
                (Into::Vpn { rd: a, .. }, Into::Vpn { rd: b, .. }) => a == b,
                (Into::Vrf { .. }, Into::Vrf { .. }) => true,
                _ => false,
            };
            if let Some(n) = now.filter(|n| same_name(*n)) {
                self.s.crossings.there.insert((n, prefix));
                continue;
            }
            let Some((rd, to)) = self.s.on_the_other_side((c.family, prefix), at) else {
                continue;
            };
            out.put(Output::Crossed(Box::new(Crossed {
                through: Arc::clone(&c.name),
                family: other(c.family, &c.into),
                to,
                rd,
                route: None,
            })));
        }
        let mut families: Vec<AddressFamily> = crossings.iter().map(|c| c.family).collect();
        families.sort_unstable();
        families.dedup();
        self.s.crossings.all = crossings;
        for family in families {
            // What is deferred crosses at the end of that.
            if !self.s.deferred(family) {
                self.cross_all(family, out);
            }
        }
    }

    /// Have the best routes of `family` cross once more.
    ///
    /// Time: O(n c), n its destinations, c the crossings.
    pub(crate) fn cross_all(&mut self, family: AddressFamily, out: &mut impl Sink) {
        let Some(table) = (self.tables.get(family)).filter(|_| self.s.crossings.has(family)) else {
            return;
        };
        for (prefix, dest) in table.after(None) {
            let best = self.s.best(dest);
            self.s.cross((family, prefix), best.as_ref(), out);
        }
    }

    /// How many routes are on the other side of each crossing, with the protocol and the family
    /// here.
    ///
    /// Time: O(n), n all of them.
    #[must_use]
    pub fn crossed(&self) -> Vec<(u16, AddressFamily, usize)> {
        let all = self.s.crossings.all.iter();
        let mut counts: Vec<_> = all.map(|c| (c.source, c.family, 0)).collect();
        for (at, _) in &self.s.crossings.there {
            counts[*at].2 += 1;
        }
        counts
    }

    /// Take what has crossed from another table.
    ///
    /// Time: O(n), n of them, and what the changes they make take.
    pub fn take_crossed(&mut self, all: Vec<Crossed>, now: Instant, out: &mut impl Sink) {
        let mut changes = Vec::with_capacity(all.len());
        for c in all {
            let number = self.s.crossings.number(c.through, c.rd);
            let to = if c.family.is_unicast() {
                c.to
            } else {
                let key = vpn::labeled_key(Some(c.rd), c.to);
                self.s.cx.names.number_of(c.family, key)
            };
            changes.push((LocalSource::Crossed, to, number, c.route.map(|r| *r)));
        }
        self.apply_own(changes, now, out);
    }
}
