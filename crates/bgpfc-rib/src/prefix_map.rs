//! The tables of the RIB: values by prefix.
//!
//! A million destinations are looked up in no order, as a table comes with the
//! prefixes of a path wherever they are, and each step from one node of a tree to
//! the next is then a wait for main memory. So a table is a hash table
//! ([`Buckets`]), which finds one in about two. It grows by linear hashing (Litwin,
//! "Linear hashing: a new tool for file and table addressing", 1980), a bucket at a
//! time: there is no moment when all of it is moved, nor one with two of it in
//! memory, and it is as full at a million entries as at two.
//!
//! What a hash table does not have is an order, and much goes by it: listings that
//! are taken a page at a time, the prefixes that a VRP, an aggregate or a flow
//! specification covers. [`Keys`] are the prefixes alone, in order, in blocks of a
//! hundred or so. Only a destination that is new or goes changes them, and only
//! once somebody asks for the order.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::ops::Bound::{self, Excluded, Included, Unbounded};
use std::ops::RangeInclusive;

use bgpfc_sys::fetch;
use bgpfc_wire::prefix::{Ipv4Key, Prefix};

use crate::ahead::GROUP;

const _: () = assert!(size_of::<Ipv4Key>() == 5);
const _: () = assert!(size_of::<Prefix>() == 18);

/// A key of a table.
pub(crate) trait Key: Copy + Ord {
    /// A number that nobody can guess who does not know `seeds`, so that no peer
    /// can choose prefixes that all go in one bucket.
    fn mix(self, seeds: [u64; 2]) -> u64;
}

/// The two halves of a product folded, which each bit of both factors reaches.
fn fold(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    let low = product & u128::from(u64::MAX);
    // invariant: 64 bits.
    u64::try_from(low ^ product >> 64).unwrap_or_default()
}

/// What follows the product with a seed. Of prefixes that come one after the other the
/// products are as far apart as the seed has it, which for one in fifty leaves some buckets with
/// twice their share: this product, with the golden ratio, takes the order out of them.
fn finish(hash: u64) -> u64 {
    fold(hash, 0x9e37_79b9_7f4a_7c15)
}

impl Key for Ipv4Key {
    fn mix(self, [a, b]: [u64; 2]) -> u64 {
        finish(fold(self.to_bits() ^ a, b))
    }
}

impl Key for Prefix {
    fn mix(self, [a, b]: [u64; 2]) -> u64 {
        let (high, low, rest) = match self {
            Prefix::V4 { addr, len } => (0, u64::from(addr.to_bits()), u64::from(len)),
            Prefix::V6 { addr, len } => {
                let bits = addr.to_bits();
                // invariant: 64 bits.
                let half = |n: u128| u64::try_from(n & u128::from(u64::MAX)).unwrap_or_default();
                (half(bits >> 64), half(bits), 0x100 | u64::from(len))
            }
            Prefix::Object(n) => (0, u64::from(u32::from_be_bytes(n)), 0x200),
        };
        finish(fold(fold(high ^ a, b ^ rest) ^ low, b))
    }
}

/// How many entries a bucket has on average, at the most. A look at one goes
/// through half of its keys, five octets each and one after the other.
pub(crate) const FULL: usize = 24;

/// By how many entries a bucket grows.
pub(crate) const STEP: usize = 4;

/// The bucket of `hash`, of `n` of them: its low bits.
///
/// Time: O(1).
pub(crate) fn bucket(hash: u64, n: usize) -> usize {
    let bits = |mask: usize| {
        usize::try_from(hash & u64::try_from(mask).unwrap_or(u64::MAX)).unwrap_or_default()
    };
    let power = n.next_power_of_two();
    let i = bits(power - 1);
    if i < n { i } else { bits(power / 2 - 1) }
}

/// What hashes to one number.
#[derive(Debug)]
struct Bucket<K, V> {
    keys: Vec<K>,
    values: Vec<V>,
}

impl<K: Copy + Eq, V> Bucket<K, V> {
    const fn new() -> Bucket<K, V> {
        Bucket {
            keys: Vec::new(),
            values: Vec::new(),
        }
    }

    fn find(&self, key: K) -> Option<usize> {
        self.keys.iter().position(|k| *k == key)
    }

    fn push(&mut self, key: K, value: V) {
        if self.keys.len() == self.keys.capacity() {
            self.keys.reserve_exact(STEP);
            self.values.reserve_exact(STEP);
        }
        self.keys.push(key);
        self.values.push(value);
    }

    fn iter(&self) -> impl Iterator<Item = (K, &V)> {
        self.keys.iter().copied().zip(&self.values)
    }

    fn take(&mut self, i: usize) -> V {
        self.keys.swap_remove(i);
        let value = self.values.swap_remove(i);
        self.tighten();
        value
    }

    /// Give back room for more than two steps.
    fn tighten(&mut self) {
        if self.keys.capacity() >= self.keys.len() + 2 * STEP {
            self.keys.shrink_to(self.keys.len());
            self.values.shrink_to(self.values.len());
        }
    }
}

/// A hash table.
#[derive(Debug)]
pub(crate) struct Buckets<K, V> {
    /// With `2^n` of them and some more, the first are those that have been split:
    /// their entries go by one bit more of the hash, those of the others by `n`.
    all: Vec<Bucket<K, V>>,
    len: usize,
    seeds: [u64; 2],
}

impl<K: Key, V> Default for Buckets<K, V> {
    fn default() -> Self {
        let random = RandomState::new();
        Buckets {
            all: Vec::new(),
            len: 0,
            // Odd, so that no factor is zero.
            seeds: [random.hash_one(0u8), random.hash_one(1u8) | 1],
        }
    }
}

impl<K: Key, V> Buckets<K, V> {
    /// The bucket of `key`, of `n` of them.
    fn at(&self, key: K, n: usize) -> usize {
        bucket(key.mix(self.seeds), n)
    }

    /// Time: O(1).
    pub(crate) fn get(&self, key: K) -> Option<&V> {
        if self.all.is_empty() {
            return None;
        }
        let b = &self.all[self.at(key, self.all.len())];
        Some(&b.values[b.find(key)?])
    }

    /// Time: O(1).
    pub(crate) fn get_mut(&mut self, key: K) -> Option<&mut V> {
        if self.all.is_empty() {
            return None;
        }
        let i = self.at(key, self.all.len());
        let b = &mut self.all[i];
        let at = b.find(key)?;
        Some(&mut b.values[at])
    }

    /// Fetch from main memory what is on the way to the values of `keys`, and those, of which
    /// nothing is read yet. Each step is made for all of them before the next, which needs what it
    /// has fetched: it is there by then.
    ///
    /// Time: O(1).
    fn fetch(&self, keys: &[K]) -> [Option<&V>; GROUP] {
        let mut values = [None; GROUP];
        if self.all.is_empty() {
            return values;
        }
        let mut buckets = [None; GROUP];
        for (b, key) in buckets.iter_mut().zip(keys) {
            let bucket = &self.all[self.at(*key, self.all.len())];
            // Half of them go over the edge of a line of 64 octets.
            fetch(&bucket.keys);
            fetch(&bucket.values);
            *b = Some(bucket);
        }
        for b in buckets.iter().flatten() {
            // Three lines are all of the keys, but for few.
            for i in [0, 12, 24] {
                b.keys.get(i).map(fetch);
            }
        }
        for ((v, b), key) in values.iter_mut().zip(buckets).zip(keys) {
            *v = b.and_then(|b| Some(&b.values[b.find(*key)?]));
            v.map(fetch);
        }
        values
    }

    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// All entries, in no order.
    ///
    /// Time: O(n).
    pub(crate) fn iter(&self) -> impl Iterator<Item = (K, &V)> {
        self.all.iter().flat_map(Bucket::iter)
    }

    /// Time: O(1).
    pub(crate) fn remove(&mut self, key: K) -> Option<V> {
        if self.all.is_empty() {
            return None;
        }
        let i = self.at(key, self.all.len());
        let b = &mut self.all[i];
        let at = b.find(key)?;
        let value = b.take(at);
        self.len -= 1;
        self.join();
        Some(value)
    }

    /// Put in one that is not there yet.
    ///
    /// Time: O(1).
    pub(crate) fn insert_new(&mut self, key: K, value: V) {
        if self.len >= self.all.len() * FULL {
            self.split();
        }
        let i = self.at(key, self.all.len());
        self.all[i].push(key, value);
        self.len += 1;
    }

    /// One bucket more: it takes its share of the one that had its entries.
    fn split(&mut self) {
        let n = self.all.len();
        self.all.push(Bucket::new());
        if n == 0 {
            return;
        }
        let from = n - (n + 1).next_power_of_two() / 2;
        let old = std::mem::replace(&mut self.all[from], Bucket::new());
        let moves: Vec<bool> = (old.keys.iter()).map(|k| self.at(*k, n + 1) == n).collect();
        let theirs = moves.iter().filter(|m| **m).count();
        for (i, n) in [(from, moves.len() - theirs), (n, theirs)] {
            self.all[i].keys.reserve_exact(n);
            self.all[i].values.reserve_exact(n);
        }
        for ((key, value), moves) in old.keys.into_iter().zip(old.values).zip(moves) {
            self.all[if moves { n } else { from }].push(key, value);
        }
    }

    /// Fewer buckets, while there are twice as many as it takes.
    fn join(&mut self) {
        while self.all.len() > self.len.div_ceil(FULL / 2) {
            // invariant: there is one.
            let last = self.all.pop().unwrap();
            let n = self.all.len();
            for (key, value) in last.keys.into_iter().zip(last.values) {
                let i = self.at(key, n);
                self.all[i].push(key, value);
            }
        }
        if self.all.is_empty() {
            self.all = Vec::new();
        } else if self.all.capacity() > 64 && self.all.capacity() / 4 > self.all.len() {
            self.all.shrink_to(self.all.len() * 2);
        }
    }

    /// Heap octets, but for what the values have.
    ///
    /// Time: O(n).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        let bucket = |b: &Bucket<K, V>| {
            b.keys.capacity() * size_of::<K>() + b.values.capacity() * size_of::<V>()
        };
        self.all.iter().map(bucket).sum::<usize>() + self.all.capacity() * size_of::<Bucket<K, V>>()
    }

    /// Keep the entries `keep` says to, asked after `glance` had a look at those of
    /// its bucket. The keys of the others.
    fn retain<C: ?Sized>(
        &mut self,
        cx: &mut C,
        glance: &impl Fn(&C, &[V]),
        keep: &mut impl FnMut(&mut C, K, &mut V) -> bool,
    ) -> Vec<K> {
        let mut gone = Vec::new();
        for b in &mut self.all {
            glance(cx, &b.values);
            let mut i = 0;
            let before = b.keys.len();
            while i < b.keys.len() {
                if keep(cx, b.keys[i], &mut b.values[i]) {
                    i += 1;
                } else {
                    gone.push(b.keys.swap_remove(i));
                    b.values.swap_remove(i);
                }
            }
            if b.keys.len() < before {
                b.tighten();
            }
        }
        self.len -= gone.len();
        self.join();
        gone
    }
}

/// How many keys a block has at the most.
const BLOCK: usize = 128;

/// How many a block gets when many are made at once: with room for some more.
const FILL: usize = BLOCK * 3 / 4;

/// How many changes are kept for later at the least.
const LATER: usize = 1024;

/// Keys, in order: as of when they are asked for.
///
/// Those that come and go are only noted, and put where they belong once a quarter
/// as many are noted as there are, or when somebody asks. A full table that comes
/// or goes asks for none, and to sort many at once takes a tenth of the time of
/// finding the place of each: that is a wait for main memory or two.
#[derive(Debug)]
struct Keys<K>(RefCell<Sorted<K>>);

impl<K> Default for Keys<K> {
    fn default() -> Self {
        Keys(RefCell::new(Sorted {
            blocks: BTreeMap::new(),
            len: 0,
            later: Vec::new(),
        }))
    }
}

#[derive(Debug)]
struct Sorted<K> {
    /// The blocks, each under a key that none of its own is before and all of the
    /// block before are.
    blocks: BTreeMap<K, Vec<K>>,
    /// How many keys are in them.
    len: usize,
    /// Keys that came, or went, since: the last word on each is the last here.
    later: Vec<(K, bool)>,
}

impl<K: Copy + Ord> Keys<K> {
    /// Note that `key` is there from now on, or is not.
    fn note(&mut self, key: K, there: bool) {
        let sorted = self.0.get_mut();
        sorted.later.push((key, there));
        if sorted.later.len() >= LATER.max(sorted.len / 4) {
            sorted.settle();
        }
    }

    /// Those from `from` to `to`.
    fn range(&self, from: Bound<K>, to: Bound<K>) -> Range<'_, K> {
        Range {
            keys: self,
            from,
            to,
            some: Vec::new().into_iter(),
        }
    }
}

/// Keys in order, taken a block at a time.
struct Range<'a, K> {
    keys: &'a Keys<K>,
    from: Bound<K>,
    to: Bound<K>,
    some: std::vec::IntoIter<K>,
}

impl<K: Copy + Ord> Iterator for Range<'_, K> {
    type Item = K;

    fn next(&mut self) -> Option<K> {
        let key = self.some.next().or_else(|| {
            let mut sorted = self.keys.0.borrow_mut();
            sorted.settle();
            let some = sorted.some_from(self.from);
            self.from = some.last().map_or(self.from, |k| Excluded(*k));
            self.some = some.into_iter();
            self.some.next()
        })?;
        let within = match self.to {
            Unbounded => true,
            Included(to) => key <= to,
            Excluded(to) => key < to,
        };
        within.then_some(key)
    }
}

/// Room for `more` in `block`.
fn grow<K>(block: &mut Vec<K>, more: usize) {
    if block.capacity() - block.len() < more {
        block.reserve_exact(more.max(BLOCK / 8));
    }
}

impl<K: Copy + Ord> Sorted<K> {
    /// Put what was noted where it belongs.
    fn settle(&mut self) {
        if self.later.is_empty() {
            return;
        }
        let mut later = std::mem::take(&mut self.later);
        // Stable, so that the last word on a key is its last here.
        later.sort_by_key(|(k, _)| *k);
        if later.len() < self.blocks.len() {
            for (i, (key, there)) in later.iter().enumerate() {
                if later.get(i + 1).is_some_and(|(k, _)| k == key) {
                    continue;
                }
                if *there {
                    self.insert(*key);
                } else {
                    self.remove(*key);
                }
            }
        } else {
            self.merge(&later);
        }
        if later.capacity() <= 2 * LATER {
            later.clear();
            self.later = later;
        }
    }

    /// Make the blocks anew, with `later`, which is sorted.
    fn merge(&mut self, later: &[(K, bool)]) {
        let mut later = later.iter().peekable();
        // The last word on the next key that has one, not after `key`.
        let mut word = |key: Option<K>| -> Option<(K, bool)> {
            let next = *later.next_if(|(k, _)| key.is_none_or(|key| *k <= key))?;
            let mut last = next;
            while let Some(again) = later.next_if(|(k, _)| *k == next.0) {
                last = *again;
            }
            Some(last)
        };
        let old = std::mem::take(&mut self.blocks);
        self.len = 0;
        let mut block: Vec<K> = Vec::with_capacity(FILL);
        for key in old.into_values().flatten() {
            let mut stays = true;
            while let Some((k, there)) = word(Some(key)) {
                if k == key {
                    stays = there;
                } else if there {
                    self.put(&mut block, k);
                }
            }
            if stays {
                self.put(&mut block, key);
            }
        }
        while let Some((k, there)) = word(None) {
            if there {
                self.put(&mut block, k);
            }
        }
        if let Some(first) = block.first() {
            self.blocks.insert(*first, block);
        }
    }

    /// Append `key` to `block`, or to a new one once that is a block.
    fn put(&mut self, block: &mut Vec<K>, key: K) {
        if block.len() == FILL {
            let full = std::mem::replace(block, Vec::with_capacity(FILL));
            self.blocks.insert(full[0], full);
        }
        block.push(key);
        self.len += 1;
    }

    fn insert(&mut self, key: K) {
        let Some((&label, block)) = self.blocks.range_mut(..=key).next_back() else {
            self.insert_between(None, key);
            return;
        };
        let Err(at) = block.binary_search(&key) else {
            return;
        };
        if at == BLOCK {
            self.insert_between(Some(label), key);
            return;
        }
        self.len += 1;
        if block.len() < BLOCK {
            grow(block, 1);
            block.insert(at, key);
            return;
        }
        let cut = BLOCK / 2;
        let mut second = block.split_off(cut);
        block.shrink_to_fit();
        if at < cut {
            grow(block, 1);
            block.insert(at, key);
        } else {
            grow(&mut second, 1);
            second.insert(at - cut, key);
        }
        self.blocks.insert(second[0], second);
    }

    /// Put in `key`, which comes after all of the block under `label`, a full one, or before
    /// every block for `None`: in the block after that, which is under it from now on, or in one
    /// of its own if that is full. So a table that is sent in order leaves full blocks behind,
    /// and no order has a block for each key.
    fn insert_between(&mut self, label: Option<K>, key: K) {
        let from = label.map_or(Unbounded, Excluded);
        let next = self.blocks.range((from, Unbounded)).next();
        let next = next.filter(|(_, b)| b.len() < BLOCK).map(|(l, _)| *l);
        let next = next.and_then(|l| self.blocks.remove(&l));
        let mut block = next.unwrap_or_default();
        grow(&mut block, 1);
        block.insert(0, key);
        self.blocks.insert(key, block);
        self.len += 1;
    }

    fn remove(&mut self, key: K) {
        let Some((&label, block)) = self.blocks.range_mut(..=key).next_back() else {
            return;
        };
        let Ok(at) = block.binary_search(&key) else {
            return;
        };
        block.remove(at);
        self.len -= 1;
        if block.len() >= BLOCK / 4 {
            if block.capacity() - block.len() > BLOCK / 4 {
                block.shrink_to(block.len());
            }
            return;
        }
        // One that has become small goes into the next, or goes.
        let next = self.blocks.range((Excluded(label), Unbounded)).next();
        let next = next.filter(|(_, b)| b.len() <= BLOCK / 2).map(|(l, _)| *l);
        if let Some(next) = next.and_then(|l| self.blocks.remove(&l)) {
            if let Some(block) = self.blocks.get_mut(&label) {
                grow(block, next.len());
                block.extend(next);
            }
        } else if self.blocks.get(&label).is_some_and(Vec::is_empty) {
            self.blocks.remove(&label);
        }
    }

    /// The first keys from `from` on: those of one block, and none only if there
    /// are none.
    fn some_from(&self, from: Bound<K>) -> Vec<K> {
        let first = match from {
            Unbounded => None,
            // The block it is in, if it is there.
            Included(k) | Excluded(k) => self.blocks.range(..=k).next_back().map(|(l, _)| *l),
        };
        let blocks = (first.map_or(Unbounded, Included), Unbounded);
        let left = self.blocks.range(blocks).map(|(_, block)| {
            let skipped = block.partition_point(|k| match from {
                Unbounded => false,
                Included(from) => *k < from,
                Excluded(from) => *k <= from,
            });
            &block[skipped..]
        });
        left.into_iter()
            .find(|b| !b.is_empty())
            .map_or_default(<[K]>::to_vec)
    }
}

/// Values by keys of one kind.
#[derive(Debug)]
pub(crate) struct Map<K, V> {
    table: Buckets<K, V>,
    keys: Keys<K>,
}

impl<K: Key, V> Default for Map<K, V> {
    fn default() -> Self {
        Map {
            table: Buckets::default(),
            keys: Keys::default(),
        }
    }
}

impl<K: Key, V> Map<K, V> {
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        self.table.len()
    }

    /// Time: O(1).
    pub(crate) fn get(&self, key: K) -> Option<&V> {
        self.table.get(key)
    }

    /// Time: O(1).
    pub(crate) fn get_mut(&mut self, key: K) -> Option<&mut V> {
        self.table.get_mut(key)
    }

    /// Time: O(1), and for a key that is new O(log n) amortized.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Some(v) = self.table.get_mut(key) {
            return Some(std::mem::replace(v, value));
        }
        self.insert_new(key, value);
        None
    }

    /// [`Map::insert`] for a key that is not there.
    ///
    /// Time: O(log n) amortized.
    pub(crate) fn insert_new(&mut self, key: K, value: V) {
        self.table.insert_new(key, value);
        self.keys.note(key, true);
    }

    /// Time: O(log n) amortized.
    pub(crate) fn remove(&mut self, key: K) -> Option<V> {
        let value = self.table.remove(key)?;
        self.keys.note(key, false);
        Some(value)
    }

    /// The entries from `from` to `to`, in order.
    ///
    /// Time: O(log n), and each entry O(1).
    fn range(&self, from: Bound<K>, to: Bound<K>) -> impl Iterator<Item = (K, &V)> {
        // invariant: the keys are those of the table.
        (self.keys.range(from, to)).filter_map(|k| Some((k, self.table.get(k)?)))
    }

    /// Give `visit` the entries within `range`, in order.
    ///
    /// Time: O(log n), and each entry O(1).
    pub(crate) fn visit_range(
        &mut self,
        range: &RangeInclusive<K>,
        mut visit: impl FnMut(K, &mut V),
    ) {
        let (from, to) = (Included(*range.start()), Included(*range.end()));
        for k in self.keys.range(from, to) {
            if let Some(v) = self.table.get_mut(k) {
                visit(k, v);
            }
        }
    }

    /// Give `visit` every entry, in order.
    ///
    /// Time: O(n).
    pub(crate) fn visit(&mut self, mut visit: impl FnMut(K, &mut V)) {
        for k in self.keys.range(Unbounded, Unbounded) {
            if let Some(v) = self.table.get_mut(k) {
                visit(k, v);
            }
        }
    }

    /// Every entry, in no order.
    fn unordered(&self) -> impl Iterator<Item = (K, &V)> {
        (self.table.all.iter()).flat_map(|b| b.keys.iter().copied().zip(&b.values))
    }

    /// Every value, in no order.
    fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.table.all.iter_mut().flat_map(|b| &mut b.values)
    }

    fn retain<C: ?Sized>(
        &mut self,
        cx: &mut C,
        glance: &impl Fn(&C, &[V]),
        mut keep: impl FnMut(&mut C, K, &mut V) -> bool,
    ) {
        let gone = self.table.retain(cx, glance, &mut keep);
        for key in gone {
            self.keys.note(key, false);
        }
    }

    fn into_entries(self) -> impl Iterator<Item = (K, V)> {
        (self.table.all.into_iter()).flat_map(|b| b.keys.into_iter().zip(b.values))
    }

    /// Heap octets, but for what the values have.
    ///
    /// Time: O(n).
    #[cfg(feature = "profiling")]
    fn heap_bytes(&self) -> usize {
        let sorted = self.keys.0.borrow();
        let blocks: usize = (sorted.blocks.values())
            .map(|b| b.capacity() * size_of::<K>() + size_of::<(K, Vec<K>)>())
            .sum();
        let later = sorted.later.capacity() * size_of::<(K, bool)>();
        self.table.heap_bytes() + blocks + later
    }
}

/// One family's values by prefix. IPv4 prefixes are keyed by a 5-octet
/// [`Ipv4Key`] rather than an 18-octet [`Prefix`]. A family has one kind of
/// prefix, so one of the two maps stays empty, which costs nothing.
#[derive(Debug)]
pub(crate) struct PrefixMap<V> {
    pub(crate) v4: Map<Ipv4Key, V>,
    pub(crate) v6: Map<Prefix, V>,
}

impl<V> Default for PrefixMap<V> {
    fn default() -> Self {
        PrefixMap {
            v4: Map::default(),
            v6: Map::default(),
        }
    }
}

impl<V> PrefixMap<V> {
    /// Every entry, in no order, for which there is no need to put them in one.
    ///
    /// Time: O(1), and each O(1).
    pub(crate) fn unordered(&self) -> impl Iterator<Item = (Prefix, &V)> {
        let v4 = self.v4.unordered().map(|(k, v)| (k.prefix(), v));
        v4.chain(self.v6.unordered())
    }

    /// Time: O(1).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Time: O(1).
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Time: O(1).
    pub(crate) fn get(&self, prefix: Prefix) -> Option<&V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.get(k),
            None => self.v6.get(prefix),
        }
    }

    /// Fetch from main memory the values of `prefixes`, as many as a group at the most, and what
    /// is on the way to them.
    ///
    /// Time: O(1).
    pub(crate) fn fetch(&self, prefixes: &[Prefix]) -> [Option<&V>; GROUP] {
        if self.v4.len() == 0 {
            return self.v6.table.fetch(prefixes);
        }
        let mut keys = [Ipv4Key::default(); GROUP];
        let mut n = 0;
        for (to, key) in keys
            .iter_mut()
            .zip(prefixes.iter().filter_map(|p| Ipv4Key::new(*p)))
        {
            *to = key;
            n += 1;
        }
        self.v4.table.fetch(&keys[..n])
    }

    /// Time: O(1).
    pub(crate) fn get_mut(&mut self, prefix: Prefix) -> Option<&mut V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.get_mut(k),
            None => self.v6.get_mut(prefix),
        }
    }

    /// Every entry, in prefix order (IPv4 sorts first).
    ///
    /// Time: O(log n), and each entry O(1).
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Prefix, &V)> {
        self.after(None)
    }

    /// The entries after `from` (all of them for `None`), in prefix order.
    ///
    /// Time: O(log n), and each entry O(1).
    pub(crate) fn after(&self, from: Option<Prefix>) -> impl Iterator<Item = (Prefix, &V)> {
        let (v4, v6) = match from {
            None => (Some(Unbounded), Unbounded),
            Some(p) => match Ipv4Key::new(p) {
                Some(k) => (Some(Excluded(k)), Unbounded),
                None => (None, Excluded(p)),
            },
        };
        v4.into_iter()
            .flat_map(|from| self.v4.range(from, Unbounded))
            .map(|(k, v)| (k.prefix(), v))
            .chain(self.v6.range(v6, Unbounded))
    }

    /// Time: O(1), and each entry O(1).
    #[cfg(feature = "profiling")]
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }

    /// Every entry, taken out, in no order.
    ///
    /// Time: O(1), and each entry O(1).
    pub(crate) fn into_entries(self) -> impl Iterator<Item = (Prefix, V)> {
        (self.v4.into_entries())
            .map(|(k, v)| (k.prefix(), v))
            .chain(self.v6.into_entries())
    }

    /// Time: O(1), or O(log n) for a prefix that is new.
    pub(crate) fn insert(&mut self, prefix: Prefix, value: V) -> Option<V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.insert(k, value),
            None => self.v6.insert(prefix, value),
        }
    }

    /// Time: O(log n).
    pub(crate) fn remove(&mut self, prefix: Prefix) -> Option<V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.remove(k),
            None => self.v6.remove(prefix),
        }
    }

    /// Every value, mutably, in no order.
    ///
    /// Time: O(n), one pass.
    pub(crate) fn for_each_mut(&mut self, mut each: impl FnMut(&mut V)) {
        self.v4.values_mut().for_each(&mut each);
        self.v6.values_mut().for_each(&mut each);
    }

    /// Keep the entries `keep` says to, asked in no order.
    ///
    /// Time: O(n), one pass, and O(m log m) for the m that go.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Prefix, &mut V) -> bool) {
        self.retain_with(&mut (), |(), _| {}, |(), p, v| keep(p, v));
    }

    /// [`PrefixMap::retain`] where `keep` works with `cx`, and what it needs of a
    /// value is somewhere else in memory: `glance` has a look at some of them
    /// before `keep` is asked of each, so that the waits for it are one.
    ///
    /// Time: as [`PrefixMap::retain`].
    pub(crate) fn retain_with<C: ?Sized>(
        &mut self,
        cx: &mut C,
        glance: impl Fn(&C, &[V]),
        mut keep: impl FnMut(&mut C, Prefix, &mut V) -> bool,
    ) {
        self.v4
            .retain(cx, &glance, |cx, k, v| keep(cx, k.prefix(), v));
        self.v6.retain(cx, &glance, |cx, p, v| keep(cx, p, v));
    }

    /// Heap octets, but for what the values have.
    ///
    /// Time: O(n).
    #[cfg(feature = "profiling")]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.v4.heap_bytes() + self.v6.heap_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::*;

    fn key(n: u32) -> Ipv4Key {
        let addr = Ipv4Addr::from_bits(n << 8);
        Ipv4Key::new(Prefix::V4 { addr, len: 24 }).unwrap()
    }

    /// The parts agree with each other and with `model`.
    fn check(m: &Map<Ipv4Key, u32>, model: &BTreeMap<Ipv4Key, u32>) {
        assert_eq!(m.len(), model.len());
        let all: Vec<_> = m
            .range(Unbounded, Unbounded)
            .map(|(k, v)| (k, *v))
            .collect();
        assert_eq!(all, model.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        let n = m.table.all.len();
        assert!(n >= m.len().div_ceil(FULL) && n <= m.len().div_ceil(FULL / 2).max(1));
        for (i, b) in m.table.all.iter().enumerate() {
            assert_eq!(b.keys.len(), b.values.len());
            assert!(b.keys.iter().all(|k| m.table.at(*k, n) == i));
            assert!(b.keys.capacity() < b.keys.len() + 3 * STEP);
        }
        let sorted = m.keys.0.borrow();
        assert!(sorted.later.is_empty() && sorted.len == model.len());
        let mut before = None;
        for (label, block) in &sorted.blocks {
            assert!(!block.is_empty() && block.len() <= BLOCK && *label <= block[0]);
            assert!(before.is_none_or(|b| b < *label));
            before = block.last().copied();
        }
    }

    #[derive(Clone, Debug)]
    enum Op {
        Insert(u32, u32),
        Remove(u32),
        /// Keep those of which the value has no remainder but this one.
        Retain(u32, u32),
        Change(u32, u32),
    }

    fn op() -> impl Strategy<Value = Op> {
        let key = 0..3000u32;
        prop_oneof![
            60 => (key.clone(), any::<u32>()).prop_map(|(k, v)| Op::Insert(k, v)),
            30 => key.clone().prop_map(Op::Remove),
            1 => (1..5u32, 0..5u32).prop_map(|(n, r)| Op::Retain(n, r)),
            5 => (key, 0..200u32).prop_map(|(k, n)| Op::Change(k, n)),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// It is what a B-tree map is, whatever is done to it.
        #[test]
        fn is_an_ordered_map(ops in proptest::collection::vec(op(), 0..3000), at in 0..3000u32) {
            let mut m: Map<Ipv4Key, u32> = Map::default();
            let mut model = BTreeMap::new();
            for op in ops {
                match op {
                    Op::Insert(k, v) => {
                        prop_assert_eq!(m.insert(key(k), v), model.insert(key(k), v));
                    }
                    Op::Remove(k) => {
                        prop_assert_eq!(m.remove(key(k)), model.remove(&key(k)));
                    }
                    Op::Retain(n, r) => {
                        m.retain(&mut (), &|(), _| {}, |(), _, v| *v % n == r);
                        model.retain(|_, v| *v % n == r);
                        check(&m, &model);
                    }
                    Op::Change(k, n) => {
                        let range = key(k)..=key(k + n);
                        let mut seen = Vec::new();
                        m.visit_range(&range, |k, v| {
                            seen.push(k);
                            *v ^= 1;
                        });
                        let mut want = Vec::new();
                        for (k, v) in model.range_mut(range) {
                            want.push(*k);
                            *v ^= 1;
                        }
                        prop_assert_eq!(seen, want);
                    }
                }
                prop_assert_eq!(m.get(key(at)), model.get(&key(at)));
            }
            check(&m, &model);
            for from in [Included(key(at)), Excluded(key(at)), Unbounded] {
                let have: Vec<_> = m.range(from, Unbounded).collect();
                let want: Vec<_> = (model.range((from, Unbounded))).map(|(k, v)| (*k, v)).collect();
                prop_assert_eq!(have, want);
            }
            let mut all: Vec<_> = m.into_entries().collect();
            all.sort_unstable();
            prop_assert_eq!(all, model.into_iter().collect::<Vec<_>>());
        }
    }

    /// Up and down in every order there is a rule for, and no more room than it
    /// takes at any size.
    #[test]
    fn is_as_full_at_every_size() {
        const N: u32 = 20_000;
        let orders: [fn(u32) -> u32; 3] = [|i| i, |i| N - 1 - i, |i| i * 7919 % N];
        for up in orders {
            for down in orders {
                let mut m = Map::default();
                let mut model = BTreeMap::new();
                for i in 0..N {
                    m.insert(key(up(i)), i);
                    model.insert(key(up(i)), i);
                    if i % 1999 == 0 || i + 1 == N {
                        check(&m, &model);
                    }
                }
                // Half full at the least: only what is split has room to spare.
                let blocks = m.keys.0.borrow().blocks.len();
                assert!(blocks <= 2 * model.len().div_ceil(BLOCK), "{blocks}");
                for i in 0..N {
                    assert_eq!(m.remove(key(down(i))), model.remove(&key(down(i))));
                    if i % 1999 == 0 || i + 1 == N {
                        check(&m, &model);
                    }
                }
                assert!(m.table.all.is_empty() && m.keys.0.borrow().blocks.is_empty());
            }
        }
    }

    /// Keys that come backwards after a full block, each asked for before the next one comes,
    /// share blocks, as any do.
    #[test]
    fn backwards_between_two_blocks_is_as_full() {
        let mut keys = Keys::default();
        let [n, first] = [BLOCK, FILL].map(|n| u32::try_from(n).unwrap());
        // The second one of these is full.
        let ends = (0..first + n).chain(100 * n..101 * n);
        for k in ends.chain((50 * n..60 * n).rev()) {
            keys.note(key(k), true);
            assert_eq!(keys.range(Included(key(k)), Unbounded).next(), Some(key(k)));
        }
        let sorted = keys.0.borrow();
        assert_eq!(sorted.len, 12 * BLOCK + FILL);
        assert!(sorted.blocks.len() <= 25, "{}", sorted.blocks.len());
    }

    #[test]
    fn prefix_map_holds_both_kinds_in_prefix_order() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let mut m: PrefixMap<u32> = PrefixMap::default();
        assert!(m.is_empty());
        assert_eq!(m.insert(p("2001:db8::/32"), 1), None);
        assert_eq!(m.insert(p("192.0.2.0/24"), 2), None);
        assert_eq!(m.insert(p("10.0.0.0/8"), 3), None);
        assert_eq!(m.insert(p("10.0.0.0/8"), 4), Some(3));
        assert_eq!(m.insert(p("10.0.0.0/16"), 5), None);
        assert_eq!(m.len(), 4);
        assert_eq!(m.get(p("192.0.2.0/24")), Some(&2));
        assert_eq!(m.get(p("192.0.2.0/25")), None);
        let order: Vec<String> = m.iter().map(|(p, _)| p.to_string()).collect();
        assert_eq!(
            order,
            ["10.0.0.0/8", "10.0.0.0/16", "192.0.2.0/24", "2001:db8::/32"]
        );
        let after = |from: &str| -> Vec<String> {
            m.after(Some(p(from))).map(|(p, _)| p.to_string()).collect()
        };
        assert_eq!(
            after("10.0.0.0/8"),
            ["10.0.0.0/16", "192.0.2.0/24", "2001:db8::/32"]
        );
        assert_eq!(after("192.0.2.0/24"), ["2001:db8::/32"]);
        assert_eq!(after("::/0"), ["2001:db8::/32"]);
        assert_eq!(after("2001:db8::/32"), Vec::<String>::new());
        assert_eq!(m.remove(p("2001:db8::/32")), Some(1));
        m.retain(|p, v| {
            *v += 1;
            p.prefix_len() <= 16
        });
        let mut left: Vec<_> = m.into_entries().map(|(_, v)| v).collect();
        left.sort_unstable();
        assert_eq!(left, [5, 6]);
    }

    /// Prefixes that differ in anything hash to numbers that do, and with any seeds those that
    /// follow each other go to all buckets alike.
    #[test]
    fn hashes_spread() {
        let mut state = 1u64;
        let mut next = || {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            state ^ state >> 32
        };
        for _ in 0..60 {
            let seeds = [next(), next() | 1];
            let mut all = std::collections::HashSet::new();
            let mut low = [0u32; 64];
            let mut n = 0;
            for i in 0..5000u32 {
                let v6 = std::net::Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i) << 80);
                for p in [
                    Prefix::Object(i.to_be_bytes()),
                    Prefix::new(Ipv4Addr::from_bits(i).into(), 32).unwrap(),
                    Prefix::new(v6.into(), 48).unwrap(),
                    Prefix::new(v6.into(), 64).unwrap(),
                    Prefix::new((v6.to_bits() | u128::from(i)).to_ipv6().into(), 128).unwrap(),
                ] {
                    let hash = p.mix(seeds);
                    all.insert(hash);
                    low[usize::try_from(hash % 64).unwrap()] += 1;
                    n += 1;
                }
            }
            assert_eq!(all.len(), n);
            // Expected are 390 of each.
            assert!(
                low.iter().all(|c| (280..505).contains(c)),
                "{seeds:?} {low:?}"
            );
        }
    }

    trait ToIpv6 {
        fn to_ipv6(self) -> std::net::Ipv6Addr;
    }

    impl ToIpv6 for u128 {
        fn to_ipv6(self) -> std::net::Ipv6Addr {
            self.into()
        }
    }
}
