//! What the memory of a RIB goes to.
//!
//! What there is of each thing is counted anyway. What it takes is worked out from some of it,
//! spread evenly over all, where there is much: a look at every set of attributes of a large
//! table would keep the RIB from its work for a good part of a second.

use crate::Rib;
use crate::join::Join;

/// How many of a kind are looked at, at the most.
const SAMPLE: usize = 4096;

/// How many there are of something, and the octets they take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Use {
    /// How many.
    pub count: usize,
    /// Octets, with what the C library adds to each piece.
    pub octets: usize,
}

/// What the memory of a RIB goes to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryUse {
    /// Destinations, each with its first route.
    pub destinations: Use,
    /// The destinations in order, for listings and what covers what.
    pub order: Use,
    /// The routes, and the pages that those of destinations with several are in.
    pub routes: Use,
    /// Sets of attributes, but for what `communities` has.
    pub attributes: Use,
    /// Lists of communities, and attributes that few routes have, each once.
    pub communities: Use,
    /// The numbers that routes have for their attributes, and how a set is found.
    pub numbers: Use,
    /// What import policies changed, to have routes as they were received.
    pub changed: Use,
    /// Next hops, with the destinations that have a route through each.
    pub next_hops: Use,
    /// Destinations that are remembered for a neighbor that is told of changes later.
    pub later: Use,
}

impl MemoryUse {
    /// Each kind, with a name for it.
    #[must_use]
    pub fn all(&self) -> [(&'static str, Use); 9] {
        [
            ("destinations", self.destinations),
            ("destination order", self.order),
            ("routes", self.routes),
            ("attribute sets", self.attributes),
            ("community lists", self.communities),
            ("attribute index", self.numbers),
            ("policy changes", self.changed),
            ("next hops", self.next_hops),
            ("delayed updates", self.later),
        ]
    }

    fn all_mut(&mut self) -> [&mut Use; 9] {
        [
            &mut self.destinations,
            &mut self.order,
            &mut self.routes,
            &mut self.attributes,
            &mut self.communities,
            &mut self.numbers,
            &mut self.changed,
            &mut self.next_hops,
            &mut self.later,
        ]
    }
}

impl Join for MemoryUse {
    fn join(&mut self, other: MemoryUse) {
        // Every part has the next hops, for its own destinations.
        let next_hops = self.next_hops.count.max(other.next_hops.count);
        for (all, (_, more)) in self.all_mut().into_iter().zip(other.all()) {
            all.count += more.count;
            all.octets += more.octets;
        }
        self.next_hops.count = next_hops;
    }
}

/// What an allocation of `octets` takes: glibc has eight more for itself, and gives multiples
/// of 16 from 32 on. Others are much the same.
pub(crate) const fn block(octets: usize) -> usize {
    match octets {
        0 => 0,
        1..=24 => 32,
        _ => (octets + 8).next_multiple_of(16),
    }
}

/// What a vector with room for `n` of `T` takes.
pub(crate) const fn room<T>(n: usize) -> usize {
    block(n * size_of::<T>())
}

/// The sum of `of` over `all`, `len` of them, by [`SAMPLE`] of them at the most.
///
/// Time: O(1).
pub(crate) fn sum<T>(
    all: impl Iterator<Item = T>,
    len: usize,
    mut of: impl FnMut(T) -> usize,
) -> usize {
    let mut seen = 0;
    let mut sum = 0;
    for one in all.step_by(len.div_ceil(SAMPLE).max(1)) {
        seen += 1;
        sum += of(one);
    }
    scaled(sum, len, seen)
}

/// `sum`, that of `seen` of them, for all `len`.
pub(crate) fn scaled(sum: usize, len: usize, seen: usize) -> usize {
    if len <= seen {
        return sum;
    }
    let all = sum as u128 * len as u128 / seen.max(1) as u128;
    usize::try_from(all).unwrap_or(usize::MAX)
}

/// The same for what can only be gone through one after the other: by the first of them.
///
/// Time: O(1).
pub(crate) fn sum_of_first<T>(
    all: impl Iterator<Item = T>,
    len: usize,
    of: impl FnMut(T) -> usize,
) -> usize {
    let sum = all.take(SAMPLE).map(of).sum();
    scaled(sum, len, SAMPLE)
}

impl Rib {
    /// What the memory goes to, about.
    ///
    /// Time: O(p + h + w), p the neighbors, h the next hops and w what waits for the neighbors'
    /// advertisement intervals, whatever routes there are.
    #[must_use]
    pub fn memory(&self) -> MemoryUse {
        let mut all = MemoryUse::default();
        self.s.pool().memory(&mut all);
        all.next_hops = self.s.nexthops.memory();
        for table in self.tables.values() {
            table.memory(&mut all);
        }
        for peer in self.s.peers.iter().flatten() {
            all.routes.count += peer.adj_in_count.values().sum::<usize>();
            for pacing in peer.pacing.values() {
                all.later.count += pacing.remembered();
                all.later.octets += pacing.heap_bytes();
            }
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sample_gives_the_sum() {
        assert_eq!(sum([1, 2, 3].iter(), 3, |n| *n), 6);
        assert_eq!(sum([0usize; 0].iter(), 0, |n| *n), 0);
        for len in [SAMPLE, SAMPLE + 1, 100_000, 1_000_003] {
            assert_eq!(sum(0..len, len, |_| 10), len * 10);
            let about = sum(0..len, len, |n| n);
            let exact = len * (len - 1) / 2;
            assert!(
                about.abs_diff(exact) < exact / 100,
                "{len}: {about} {exact}"
            );
            assert_eq!(sum_of_first(0..len, len, |_| 10), len * 10);
        }
    }

    #[test]
    fn a_block_is_as_large_as_glibc_makes_it() {
        let sizes = [0, 1, 24, 25, 40, 41, 56].map(block);
        assert_eq!(sizes, [0, 32, 32, 48, 48, 64, 64]);
    }

    #[test]
    fn parts_add_up_and_have_the_same_next_hops() {
        let one = |count, octets| Use { count, octets };
        let part = MemoryUse {
            routes: one(3, 24),
            next_hops: one(2, 100),
            ..MemoryUse::default()
        };
        let mut all = part;
        all.join(part);
        assert_eq!(all.routes, one(6, 48));
        assert_eq!(all.next_hops, one(2, 200));
    }
}
