//! Numbers by a number: the index and the links of an
//! [`AttrPool`](crate::pool::AttrPool).
//!
//! A hash table that grows a bucket at a time, as
//! [`Buckets`](crate::prefix_map::Buckets) does. Both numbers have four octets, so that they
//! are in one list: with two, their headers and what the allocator rounds up came to three
//! octets for each.

use crate::memory::{room, sum};
use crate::prefix_map::{FULL, STEP, bucket};

/// A table of numbers by keys that are spread over the low bits: hashes, or numbers that are
/// given out one after the other.
#[derive(Debug, Default)]
pub(crate) struct Numbers {
    all: Vec<Vec<[u32; 2]>>,
    len: usize,
}

impl Numbers {
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Of the numbers with this key the one that `is` it.
    ///
    /// Time: O(1).
    pub(crate) fn find_by(&self, key: u32, is: impl Fn(u32) -> bool) -> Option<u32> {
        if self.all.is_empty() {
            return None;
        }
        let mut there = self.all[bucket(key.into(), self.all.len())].iter();
        there.find(|[k, n]| *k == key && is(*n)).map(|[_, n]| *n)
    }

    /// The number of a key that has but one.
    ///
    /// Time: O(1).
    pub(crate) fn get(&self, key: u32) -> Option<u32> {
        self.find_by(key, |_| true)
    }

    /// Put in one that is not there yet.
    ///
    /// Time: O(1).
    pub(crate) fn insert_new(&mut self, key: u32, number: u32) {
        if self.len >= self.all.len() * FULL {
            self.split();
        }
        let i = bucket(key.into(), self.all.len());
        push(&mut self.all[i], [key, number]);
        self.len += 1;
    }

    /// Take out the one that `is` it.
    ///
    /// Time: O(1).
    pub(crate) fn remove_by(&mut self, key: u32, is: impl Fn(u32) -> bool) -> Option<u32> {
        if self.all.is_empty() {
            return None;
        }
        let i = bucket(key.into(), self.all.len());
        let b = &mut self.all[i];
        let at = b.iter().position(|[k, n]| *k == key && is(*n))?;
        let [_, number] = b.swap_remove(at);
        if b.capacity() >= b.len() + 2 * STEP {
            b.shrink_to_fit();
        }
        self.len -= 1;
        self.join();
        Some(number)
    }

    /// One bucket more: it takes its share of the one that had its entries.
    fn split(&mut self) {
        let n = self.all.len();
        self.all.push(Vec::new());
        if n == 0 {
            return;
        }
        let from = n - (n + 1).next_power_of_two() / 2;
        let old = std::mem::take(&mut self.all[from]);
        let moves = |e: &&[u32; 2]| bucket(e[0].into(), n + 1) == n;
        let theirs = old.iter().filter(moves).count();
        self.all[n].reserve_exact(theirs);
        self.all[from].reserve_exact(old.len() - theirs);
        for e in &old {
            self.all[if moves(&e) { n } else { from }].push(*e);
        }
    }

    /// Fewer buckets, while there are twice as many as it takes.
    fn join(&mut self) {
        while self.all.len() > self.len.div_ceil(FULL / 2) {
            // invariant: there is one.
            let last = self.all.pop().unwrap();
            let n = self.all.len();
            for e in last {
                push(&mut self.all[bucket(e[0].into(), n)], e);
            }
        }
        if self.all.is_empty() {
            self.all = Vec::new();
        } else if self.all.capacity() > 64 && self.all.capacity() / 4 > self.all.len() {
            self.all.shrink_to(self.all.len() * 2);
        }
    }

    /// What it takes, about.
    ///
    /// Time: O(1).
    pub(crate) fn octets(&self) -> usize {
        let each = |b: &Vec<[u32; 2]>| room::<[u32; 2]>(b.capacity());
        room::<Vec<[u32; 2]>>(self.all.capacity()) + sum(self.all.iter(), self.all.len(), each)
    }

    /// Heap octets.
    ///
    /// Time: O(n).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        let lists: usize = self.all.iter().map(Vec::capacity).sum();
        lists * size_of::<[u32; 2]>() + self.all.capacity() * size_of::<Vec<[u32; 2]>>()
    }
}

fn push(bucket: &mut Vec<[u32; 2]>, entry: [u32; 2]) {
    if bucket.len() == bucket.capacity() {
        bucket.reserve_exact(STEP);
    }
    bucket.push(entry);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// Whatever comes and goes, it has what a map has.
        #[test]
        fn it_is_a_map(all in prop::collection::vec((0u32..600, any::<bool>()), 0..2000)) {
            let (mut numbers, mut model) = (Numbers::default(), BTreeMap::new());
            for (i, (key, put)) in (0u32..).zip(all) {
                if put && !model.contains_key(&key) {
                    numbers.insert_new(key, i);
                    model.insert(key, i);
                } else if !put {
                    prop_assert_eq!(numbers.remove_by(key, |_| true), model.remove(&key));
                }
                prop_assert_eq!(numbers.len(), model.len());
            }
            for key in 0..600 {
                prop_assert_eq!(numbers.get(key), model.get(&key).copied());
            }
        }
    }

    #[test]
    fn several_have_one_key() {
        let mut numbers = Numbers::default();
        for n in 0..100 {
            numbers.insert_new(7, n);
        }
        assert_eq!(numbers.find_by(7, |n| n == 61), Some(61));
        assert_eq!(numbers.remove_by(7, |n| n == 61), Some(61));
        assert_eq!(numbers.find_by(7, |n| n == 61), None);
        assert_eq!(numbers.len(), 99);
        for n in (0..100).filter(|n| *n != 61) {
            assert_eq!(numbers.remove_by(7, |m| m == n), Some(n));
        }
        assert_eq!((numbers.len(), numbers.heap_bytes()), (0, 0));
    }
}
