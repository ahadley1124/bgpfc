//! Aggregates (RFC 4271 §9.2.2.2, §5.1.6, §5.1.7; RFC 9774 §5, §6): a route
//! of our own ([`crate::local`]) to a prefix, announced while the Loc-RIB
//! has a more specific route within it, a contributor.
//!
//! This is the "consistent brief" aggregation of RFC 9774 §5.2, the one it
//! asks for: no `AS_SET`, and an `AS_PATH` that always ends in the same AS.
//! That is our own unless the operator names another, and then the path is
//! what the contributors' have in common up to that AS.
//!
//! RFC 9774 §6.2: "An aggregate prefix SHOULD NOT be announced to the
//! contributing ASes. Instead, more specific prefixes (from the aggregate)
//! SHOULD be announced to each contributing AS". So an external peer whose AS
//! is in the path of a contributor never gets the aggregate, and the others
//! may be spared the contributors (`summary-only`).
//!
//! What the contributors have is kept as counts, brought up to date as the
//! best routes change, so that a change costs the same however many there
//! are.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use bgpfc_wire::as_path::{AsPath, SegmentType};
use bgpfc_wire::attribute::{Aggregator, Origin};
use bgpfc_wire::community::{Community, LargeCommunity};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{Asn, RouterId};
use bgpfc_wire::update::PeerKind;

use crate::addpath::Sync;
use crate::attrs::{Forward, PathAttrs, sort_unique};
use crate::export::Batch;
use crate::local::{LocalSource, attributes};
use crate::peer::PeerInfo;
use crate::store::{PeerId, Route};
use crate::{Exporting, Rib, Sink};

/// How a prefix is aggregated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aggregation {
    /// The contributors: more specific routes within one of these prefixes
    /// and of a length from the one to the other; none for all of them.
    pub contributors: Option<Vec<(Prefix, u8, u8)>>,
    /// The AS the `AS_PATH` ends in, if not ours.
    pub origin_as: Option<Asn>,
    /// The contributors are not announced beside the aggregate, but to the
    /// contributing ASes.
    pub summary_only: bool,
    /// The COMMUNITIES of the aggregate.
    pub communities: Vec<Community>,
    /// Its `LARGE_COMMUNITY`.
    pub large_communities: Vec<LargeCommunity>,
}

impl Aggregation {
    /// Whether a route to `prefix`, one more specific than the aggregate and
    /// within it, contributes.
    fn takes(&self, prefix: Prefix) -> bool {
        self.contributors.as_ref().is_none_or(|ranges| {
            ranges.iter().any(|(within, least, most)| {
                (*least..=*most).contains(&prefix.prefix_len()) && within.contains(&prefix)
            })
        })
    }
}

/// What an aggregate takes of a best route.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    med: Option<u32>,
    origin: Origin,
    atomic: bool,
    path: AsPath,
}

impl Seen {
    /// Of `route`, unless it is an aggregate itself: one does not make
    /// another.
    pub(crate) fn of(route: &Route, aggregates: Option<PeerId>) -> Option<Seen> {
        (Some(route.peer) != aggregates).then(|| Seen {
            med: route.attrs.med(),
            origin: route.attrs.origin(),
            atomic: route.attrs.atomic_aggregate(),
            path: route.attrs.as_path().to_owned(),
        })
    }

    /// The path as it goes into the aggregate's, and whether ASes are left
    /// out of it; `None` if it does not lead to `origin_as`.
    fn cut(&self, origin_as: Option<Asn>) -> Option<(Vec<Asn>, bool)> {
        let Some(last) = origin_as else {
            return Some((Vec::new(), self.path.asns().next().is_some()));
        };
        // RFC 9774 §5.2: "truncate the AS_PATH after the right-most instance
        // of the desired origin AS for the aggregate."
        let first = self.path.segments().next();
        let mut asns: Vec<Asn> = (first.filter(|s| s.kind == SegmentType::Sequence))
            .into_iter()
            .flat_map(bgpfc_wire::as_path::Segment::asns)
            .collect();
        asns.truncate(asns.iter().rposition(|a| *a == last)? + 1);
        let whole = self.path.asns().count();
        let cut = whole > asns.len();
        Some((asns, cut))
    }
}

/// The contributors with one `MULTI_EXIT_DISC`.
#[derive(Debug, Default)]
struct Group {
    /// How many have each ORIGIN.
    origins: BTreeMap<Origin, usize>,
    /// How many have `ATOMIC_AGGREGATE`, or a path that is cut.
    shortened: usize,
    /// How many have each path, as cut.
    paths: BTreeMap<Vec<Asn>, usize>,
}

/// One more, or one less, of `key`.
///
/// Time: O(log n), n the keys.
fn count<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K, more: bool) {
    match counts.entry(key) {
        Entry::Occupied(mut e) if more => *e.get_mut() += 1,
        Entry::Occupied(mut e) if *e.get() > 1 => *e.get_mut() -= 1,
        Entry::Occupied(e) => drop(e.remove()),
        Entry::Vacant(e) if more => drop(e.insert(1)),
        Entry::Vacant(_) => {}
    }
}

/// An aggregate, with what its contributors have.
#[derive(Debug, Default)]
struct Aggregate {
    config: Aggregation,
    /// By `MULTI_EXIT_DISC`. RFC 4271 §9.2.2.2: "Routes that have different
    /// `MULTI_EXIT_DISC` attributes SHALL NOT be aggregated", so the first
    /// group alone, that with none or the lowest, gives the aggregate its
    /// attributes. The others keep it alive all the same.
    groups: BTreeMap<Option<u32>, Group>,
    /// How many contributors have each AS in their path.
    asns: BTreeMap<Asn, usize>,
}

impl Aggregate {
    fn note(&mut self, seen: &Seen, more: bool) {
        let Some((path, cut)) = seen.cut(self.config.origin_as) else {
            return;
        };
        let group = self.groups.entry(seen.med).or_default();
        count(&mut group.origins, seen.origin, more);
        count(&mut group.paths, path, more);
        if seen.atomic || cut {
            group.shortened = if more {
                group.shortened + 1
            } else {
                group.shortened.saturating_sub(1)
            };
        }
        if group.paths.is_empty() {
            self.groups.remove(&seen.med);
        }
        for asn in seen.path.asns().collect::<BTreeSet<_>>() {
            count(&mut self.asns, asn, more);
        }
    }

    /// The aggregate as we announce it, if there is one.
    fn attributes(&self, prefix: Prefix, us: (Asn, Option<RouterId>)) -> Option<PathAttrs> {
        let (_, group) = self.groups.first_key_value()?;
        // RFC 4271 §9.2.2.2: "determine the longest leading sequence of
        // tuples ... common to all the AS_PATH attributes".
        let mut paths = group.paths.keys();
        let first = paths.next()?;
        let common = paths.fold(first.len(), |n, path| {
            let same = first.iter().zip(path).take_while(|(a, b)| a == b).count();
            n.min(same)
        });
        let mut path = first[..common].to_vec();
        if let Some(last) = self.config.origin_as {
            // Paths to that AS with nothing in common have none for the
            // aggregate.
            path.truncate(path.iter().rposition(|a| *a == last)? + 1);
        }
        let shortened = group.shortened > 0 || group.paths.keys().any(|p| p.len() > path.len());
        // "INCOMPLETE" if any has that, else "EGP" if any has that.
        let origin = *group.origins.keys().next_back()?;
        // RFC 4632 §5.1: whoever announces an aggregate "must discard packets
        // that match the aggregate route, but not any of the more-specific
        // routes."
        let mut attrs = attributes(prefix, origin, Forward::Discard);
        attrs.as_path = AsPath::sequence(&path);
        // RFC 4271 §5.1.6, RFC 9774 §5.2: where ASes are left out.
        attrs.atomic_aggregate = shortened;
        // RFC 4271 §5.1.7: "SHALL contain its own AS number and IP address".
        attrs.aggregator = us.1.map(|id| Aggregator {
            asn: us.0,
            address: id.to_u32().into(),
        });
        attrs.communities = self.config.communities.clone().into();
        sort_unique(&mut attrs.communities);
        attrs.large_communities = self.config.large_communities.clone().into();
        attrs.normalise();
        Some(attrs)
    }
}

/// What the peers are to hear of an aggregate and what is within it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    config: Aggregation,
    /// The aggregate is announced.
    active: bool,
    /// The ASes in the paths of the contributors.
    asns: BTreeSet<Asn>,
}

impl Summary {
    /// Whether `to` is in a contributing AS.
    fn contributes(&self, to: &PeerInfo) -> bool {
        to.kind == PeerKind::External && self.asns.contains(&to.remote_as)
    }

    /// Whether `to` is not sent the contributors.
    ///
    /// NOTE(interop): only external peers. FRR's `summary-only` keeps the
    /// contributors from internal peers as well, but these need them: they
    /// have neighbors of their own in the contributing ASes to announce them
    /// to.
    fn hides_contributors(&self, to: &PeerInfo) -> bool {
        self.active
            && self.config.summary_only
            && to.kind == PeerKind::External
            && !self.contributes(to)
    }
}

/// So many aggregates are looked through faster than one is looked for of each length.
const FEW: usize = 24;

/// The aggregates of `all` that `prefix` is within, or is.
///
/// Time: O(l log n), l the bits of the prefix, n the aggregates; O(1) for a few.
fn covering<V>(all: &BTreeMap<Prefix, V>, prefix: Prefix) -> impl Iterator<Item = (Prefix, &V)> {
    let few = all.len() <= FEW;
    let each = few.then(|| all.iter().filter(move |(p, _)| p.contains(&prefix)));
    let lengths = (!few && !prefix.is_object())
        .then(|| 0..=prefix.prefix_len())
        .into_iter()
        .flatten();
    let found = lengths.filter_map(move |len| {
        let shorter = Prefix::new(prefix.addr(), len)?;
        all.get_key_value(&shorter)
    });
    (each.into_iter().flatten().chain(found)).map(|(p, v)| (*p, v))
}

/// Those of every aggregate.
#[derive(Clone, Debug, Default)]
pub(crate) struct Summaries(BTreeMap<Prefix, Summary>);

impl Summaries {
    /// Whether there is no aggregate.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `prefix` is an aggregate, or within one.
    pub(crate) fn cover(&self, prefix: Prefix) -> bool {
        covering(&self.0, prefix).next().is_some()
    }

    /// Whether aggregation keeps the route to `prefix` from `to`; `aggregate`
    /// if it is an aggregate itself.
    pub(crate) fn hide(&self, prefix: Prefix, aggregate: bool, to: &PeerInfo) -> bool {
        if self.0.is_empty() {
            return false;
        }
        if aggregate {
            return self.0.get(&prefix).is_some_and(|s| s.contributes(to));
        }
        covering(&self.0, prefix)
            .any(|(p, s)| p != prefix && s.config.takes(prefix) && s.hides_contributors(to))
    }
}

/// A best route that changed within an aggregate: what the old one and the
/// new one have.
pub(crate) type Moved = (Prefix, Option<Seen>, Option<Seen>);

/// The aggregates of the configuration.
#[derive(Debug, Default)]
pub(crate) struct Aggregates(BTreeMap<Prefix, Aggregate>);

impl Aggregates {
    /// Note a change: the aggregates it is one for.
    fn note(&mut self, (prefix, old, new): &Moved, touched: &mut BTreeSet<Prefix>) {
        let all = covering(&self.0, *prefix);
        let within = all.filter(|(p, a)| p != prefix && a.config.takes(*prefix));
        for p in within.map(|(p, _)| p).collect::<Vec<_>>() {
            // invariant: found there.
            let a = self.0.get_mut(&p).unwrap();
            if let Some(old) = old {
                a.note(old, false);
            }
            if let Some(new) = new {
                a.note(new, true);
            }
            touched.insert(p);
        }
    }
}

impl Rib {
    /// Aggregate `config` from now on, and nothing else.
    pub(crate) fn set_aggregates(
        &mut self,
        config: &BTreeMap<Prefix, Aggregation>,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let gone: Vec<Prefix> = (self.aggregates.0.keys())
            .filter(|p| !config.contains_key(p))
            .copied()
            .collect();
        for prefix in gone {
            self.aggregates.0.remove(&prefix);
            // The contributors first, then the withdrawal.
            self.set_summary(prefix, None, now, out);
            let withdrawn = self.due(LocalSource::Aggregated, vec![prefix], false, now);
            self.apply_own(withdrawn, now, out);
        }
        for (prefix, config) in config {
            let same = |a: &Aggregate| a.config == *config;
            if self.aggregates.0.get(prefix).is_none_or(|a| !same(a)) {
                let aggregate = Aggregate {
                    config: config.clone(),
                    ..Aggregate::default()
                };
                self.aggregates.0.insert(*prefix, aggregate);
                self.recount(*prefix);
            }
        }
        let all = self.aggregates.0.keys().copied().collect();
        self.settle(all, now, out);
    }

    /// Count the contributors of the aggregate `prefix` from the tables.
    fn recount(&mut self, prefix: Prefix) {
        let own = self.s.id(LocalSource::Aggregated.addr());
        let Some(aggregate) = self.aggregates.0.get_mut(&prefix) else {
            return;
        };
        aggregate.groups.clear();
        aggregate.asns.clear();
        let Some(table) = self.tables.get(prefix.family()) else {
            return;
        };
        for (p, dest) in table.after(Some(prefix)) {
            if !prefix.contains(&p) {
                break;
            }
            if aggregate.config.takes(p)
                && let Some(seen) = self.s.best(dest).and_then(|r| Seen::of(&r, own))
            {
                aggregate.note(&seen, true);
            }
        }
    }

    /// Count the contributors of every aggregate anew: while route selection
    /// is deferred nothing says which best routes change.
    pub(crate) fn recount_all(&mut self, now: Instant, out: &mut impl Sink) {
        let all: BTreeSet<Prefix> = self.aggregates.0.keys().copied().collect();
        for prefix in &all {
            self.recount(*prefix);
        }
        self.settle(all, now, out);
    }

    /// Bring the aggregates up to date with the best routes that changed
    /// since the last time. To be called at the end of every input.
    pub(crate) fn aggregate(&mut self, now: Instant, out: &mut impl Sink) {
        let moved = std::mem::take(&mut self.s.moved);
        if moved.is_empty() {
            return;
        }
        let mut touched = BTreeSet::new();
        for m in &moved {
            self.aggregates.note(m, &mut touched);
        }
        self.settle(touched, now, out);
    }

    /// The attributes of the aggregate `prefix`, if it has contributors.
    pub(crate) fn aggregated(&self, prefix: Prefix) -> Option<PathAttrs> {
        let us = (self.s.cx.us.outside, self.s.cx.router_id);
        self.aggregates.0.get(&prefix)?.attributes(prefix, us)
    }

    /// Announce or withdraw the aggregates `prefixes`, and tell the peers
    /// what that changes for the contributors.
    pub(crate) fn settle(&mut self, prefixes: BTreeSet<Prefix>, now: Instant, out: &mut impl Sink) {
        for prefix in prefixes {
            let Some(aggregate) = self.aggregates.0.get(&prefix) else {
                continue;
            };
            let mut summary = Summary {
                config: aggregate.config.clone(),
                active: self.has_aggregate(prefix) && self.aggregated(prefix).is_some(),
                asns: aggregate.asns.keys().copied().collect(),
            };
            // First who is not to have the aggregate, and the contributors
            // to everyone if it goes; then the aggregate; and once that is
            // announced, which may have to wait, they go.
            self.set_summary(prefix, Some(summary.clone()), now, out);
            let due = self.due(LocalSource::Aggregated, vec![prefix], false, now);
            self.apply_own(due, now, out);
            summary.active = self.has_aggregate(prefix);
            self.set_summary(prefix, Some(summary), now, out);
        }
    }

    /// Whether the aggregate `prefix` is announced.
    fn has_aggregate(&self, prefix: Prefix) -> bool {
        self.own_route(LocalSource::Aggregated, prefix, 0).is_some()
    }

    /// Have `summary` say who hears of what within the aggregate `prefix`,
    /// and tell the peers for whom that makes a difference.
    fn set_summary(
        &mut self,
        prefix: Prefix,
        summary: Option<Summary>,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let none = Summary::default();
        let old = Arc::clone(&self.s.summaries);
        let was = old.0.get(&prefix);
        if was == summary.as_ref() {
            return;
        }
        let is = summary.as_ref().unwrap_or(&none);
        let was = was.unwrap_or(&none);
        let differs = |to: &PeerInfo| {
            was.contributes(to) != is.contributes(to)
                || was.hides_contributors(to) != is.hides_contributors(to)
                || (is.hides_contributors(to) && was.config != is.config)
        };
        let peers: Vec<PeerId> = (self.s.peers.iter().flatten())
            .filter(|p| !p.leaving && differs(&p.info))
            .filter_map(|p| self.s.id(p.info.addr))
            .collect();
        let mut new = Summaries::clone(&old);
        match summary {
            Some(summary) => new.0.insert(prefix, summary),
            None => new.0.remove(&prefix),
        };
        self.s.summaries = Arc::new(new);
        self.s.regroup();
        for id in peers {
            self.reexport_within(prefix, &old, id, now, out);
        }
    }

    /// What differs for `id` within `prefix` between exporting every best
    /// route as `old` says and as the summaries now do.
    fn reexport_within(
        &mut self,
        prefix: Prefix,
        old: &Summaries,
        id: PeerId,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let family = prefix.family();
        if !self.s.peer(id).info.speaks(family) || self.s.deferred(family) {
            return;
        }
        self.s.tick(now);
        let Some(table) = self.tables.get(family) else {
            return;
        };
        let mut batch = Batch::default();
        let paths = self.s.peer(id).info.path_limit(family).is_some();
        let own = table.get(prefix).map(|dest| (prefix, dest));
        let within = (table.after(Some(prefix))).take_while(|(p, _)| prefix.contains(p));
        for (p, dest) in own.into_iter().chain(within) {
            if paths {
                self.s
                    .sync_paths(id, family, p, Some(dest), Sync::Change, &mut batch);
                continue;
            }
            let before = Exporting {
                summaries: old,
                ..self.s.exporting()
            };
            let best = self.s.best(dest);
            let before = self.s.exported(before, family, p, best.as_ref(), id);
            let after = (self.s).exported(self.s.exporting(), family, p, best.as_ref(), id);
            (self.s).offer(id, (family, p), (before, after), Some(dest), &mut batch);
        }
        self.s.send(id, family, batch, out);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::*;

    fn prefix() -> impl Strategy<Value = Prefix> {
        // Close to each other, so that many cover others.
        (0u32..64, 0u8..=32).prop_map(|(n, len)| {
            let addr = Ipv4Addr::from(0x0a00_0000 | n << 26 | n << 6 | n);
            Prefix::new(addr.into(), len).unwrap()
        })
    }

    proptest! {
        /// However many aggregates there are, those found are the ones a look at each finds.
        #[test]
        fn the_aggregates_that_cover_a_prefix_are_found(
            all in prop::collection::btree_map(prefix(), any::<u8>(), 0..80),
            of in prefix(),
        ) {
            let found: Vec<_> = covering(&all, of).collect();
            let want: Vec<_> =
                all.iter().filter(|(p, _)| p.contains(&of)).map(|(p, v)| (*p, v)).collect();
            let sorted: BTreeMap<_, _> = found.iter().copied().collect();
            prop_assert_eq!(found.len(), want.len());
            prop_assert_eq!(sorted, want.into_iter().collect::<BTreeMap<_, _>>());
            // A numbered destination is within none, not even the default route.
            prop_assert_eq!(covering(&all, Prefix::Object([10, 0, 0, 0])).count(), 0);
        }
    }
}
