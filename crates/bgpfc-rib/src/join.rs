//! What several RIBs that have a table together ([`Shard`](crate::Shard)) say of one thing, put
//! together: what one RIB with the whole table would say.

use std::hash::Hash;

use bgpfc_wire::prefix::Prefix;

use crate::nexthop::{NextHopReport, NextHopsChanged, Shift};
use crate::{
    AspaRejudged, InputCounters, PeerStats, Reimport, Rejudged, Revalidation, StartupChange, Totals,
};

/// Something of which each part of a table has its share.
pub trait Join {
    /// Add what `other`, another part, has.
    fn join(&mut self, other: Self);
}

/// Add the counts of `other` to those with the same key, and keep the order of the keys.
fn add<K: PartialEq + Copy>(
    to: &mut Vec<(K, usize)>,
    other: Vec<(K, usize)>,
    place: impl Fn(&K) -> usize,
) {
    for (k, n) in other {
        match to.iter_mut().find(|(o, _)| *o == k) {
            Some((_, all)) => *all += n,
            None => to.push((k, n)),
        }
    }
    to.sort_by_key(|(k, _)| place(k));
}

/// The same for changes from one of `all` to another.
fn add_changes<S: PartialEq + Copy>(
    to: &mut Vec<(S, S, usize)>,
    other: Vec<(S, S, usize)>,
    all: &[S],
) {
    let pairs = |v: Vec<(S, S, usize)>| v.into_iter().map(|(a, b, n)| ((a, b), n)).collect();
    let mut sum: Vec<((S, S), usize)> = pairs(std::mem::take(to));
    let at = |s: &S| all.iter().position(|o| o == s).unwrap_or(all.len());
    add(&mut sum, pairs(other), |(a, b)| {
        at(a) * (all.len() + 1) + at(b)
    });
    *to = sum.into_iter().map(|((a, b), n)| (a, b, n)).collect();
}

/// The first `most` of two sorted lists, and how many are left out.
fn first<T>(to: &mut Vec<T>, other: Vec<T>, most: usize, key: impl Fn(&T) -> Prefix) -> usize {
    to.extend(other);
    to.sort_by_key(|t| key(t));
    let left = to.len().saturating_sub(most);
    to.truncate(most);
    left
}

impl Join for Revalidation {
    fn join(&mut self, other: Revalidation) {
        self.routes += other.routes;
        add_changes(&mut self.changes, other.changes, &crate::RovState::ALL);
        add_changes(&mut self.aspa, other.aspa, &crate::AspaState::ALL);
        self.destinations += other.destinations;
        first(&mut self.sample, other.sample, Revalidation::SAMPLE, |p| *p);
        self.best_changed += other.best_changed;
        self.held += other.held;
        self.released += other.released;
        let most = Revalidation::LISTED;
        self.unlisted += first(&mut self.transitions, other.transitions, most, |t| t.prefix);
        self.unlisted += other.unlisted;
    }
}

impl Join for Rejudged {
    fn join(&mut self, other: Rejudged) {
        self.routes += other.routes;
        self.held += other.held;
        self.released += other.released;
        self.best_changed += other.best_changed;
    }
}

impl Join for StartupChange {
    fn join(&mut self, other: StartupChange) {
        self.routes += other.routes;
        self.held += other.held;
        self.released += other.released;
        self.best_changed += other.best_changed;
    }
}

impl Join for AspaRejudged {
    fn join(&mut self, other: AspaRejudged) {
        self.routes += other.routes;
        add_changes(&mut self.changes, other.changes, &crate::AspaState::ALL);
        self.held += other.held;
        self.released += other.released;
        self.best_changed += other.best_changed;
    }
}

/// Add those of `other` that are not there.
fn unite<T: PartialEq>(to: &mut Vec<T>, other: Vec<T>) {
    for t in other {
        if !to.contains(&t) {
            to.push(t);
        }
    }
}

impl Join for Reimport {
    fn join(&mut self, other: Reimport) {
        unite(&mut self.peers, other.peers);
        self.routes += other.routes;
        self.changed += other.changed;
        self.held += other.held;
        self.released += other.released;
        self.dropped += other.dropped;
        self.best_changed += other.best_changed;
        unite(&mut self.refresh, other.refresh);
        unite(&mut self.missing, other.missing);
    }
}

/// Add the routes of `other` to the next hops that are there, and those that are not.
///
/// Time: O(n), n the next hops of both.
pub fn join_next_hops(to: &mut Vec<NextHopReport>, other: Vec<NextHopReport>) {
    keyed(to, other, |n| n.to, |a, b| a.routes += b.routes);
    to.sort_by_key(|n| n.to);
}

/// Have `with` put each of `other` together with the one of `to` that has the same key, and add
/// those that have none.
pub fn keyed<T, K: Hash + Eq>(
    to: &mut Vec<T>,
    other: Vec<T>,
    key: impl Fn(&T) -> K,
    with: impl Fn(&mut T, T),
) {
    let places: std::collections::HashMap<K, usize> =
        to.iter().enumerate().map(|(i, t)| (key(t), i)).collect();
    for t in other {
        match places.get(&key(&t)) {
            Some(i) => with(&mut to[*i], t),
            None => to.push(t),
        }
    }
}

impl Join for NextHopsChanged {
    fn join(&mut self, other: NextHopsChanged) {
        let pairs = |n: Vec<NextHopReport>, s: Vec<Shift>| n.into_iter().zip(s).collect();
        let mut all: Vec<(NextHopReport, Shift)> = pairs(
            std::mem::take(&mut self.next_hops),
            std::mem::take(&mut self.shifts),
        );
        let other_hops = pairs(other.next_hops, other.shifts);
        keyed(
            &mut all,
            other_hops,
            |n| n.0.to,
            |a, b| a.0.routes += b.0.routes,
        );
        let count = |s| all.iter().filter(|(_, o)| *o == s).count();
        self.resolved = count(Shift::Resolved);
        self.unresolved = count(Shift::Unresolved);
        self.moved = count(Shift::Moved) + count(Shift::Rerouted);
        self.recosted = count(Shift::Recosted);
        (self.next_hops, self.shifts) = all.into_iter().unzip();
        self.held += other.held;
        self.released += other.released;
        self.best_changed += other.best_changed;
    }
}

impl Join for Totals {
    fn join(&mut self, other: Totals) {
        self.candidates += other.candidates;
        self.held += other.held;
        self.chosen += other.chosen;
    }
}

impl Join for InputCounters {
    fn join(&mut self, other: InputCounters) {
        self.announced += other.announced;
        self.withdrawn += other.withdrawn;
        self.withdrawn_in_vain += other.withdrawn_in_vain;
        self.refused += other.refused;
        self.rejected += other.rejected;
        self.duplicate_announcements += other.duplicate_announcements;
        self.cluster_loops += other.cluster_loops;
        self.as_loops += other.as_loops;
        self.originator_loops += other.originator_loops;
        self.off_link += other.off_link;
    }
}

impl Join for PeerStats {
    fn join(&mut self, other: PeerStats) {
        // Every part has the families in the same order.
        for (to, other) in [
            (&mut self.received, other.received),
            (&mut self.held, other.held),
            (&mut self.chosen, other.chosen),
            (&mut self.advertised, other.advertised),
        ] {
            let order: Vec<_> = to.iter().map(|(f, _)| *f).collect();
            let place = |f: &_| order.iter().position(|o| o == f).unwrap_or(order.len());
            add(to, other, place);
        }
        // Each has all of the neighbor's filters.
        unite(&mut self.filters, other.filters);
        self.input.join(other.input);
        unite(&mut self.over, other.over);
    }
}
