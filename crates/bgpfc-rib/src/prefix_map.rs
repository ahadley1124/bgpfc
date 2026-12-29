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
//! hundred or so, each as short as [`Sorted`] has it. Only a destination that is new
//! or goes changes them, and only once somebody asks for the order.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::iter::Peekable;
use std::ops::Bound::{self, Excluded, Included, Unbounded};
use std::ops::RangeInclusive;

use bgpfc_sys::fetch;
use bgpfc_wire::prefix::{Ipv4Key, Prefix};

use crate::ahead::GROUP;
use crate::memory::{MemoryUse, block, room, sum, sum_of_first};
use crate::sorted::{Listed, Sorted};

const _: () = assert!(size_of::<Ipv4Key>() == 5);
const _: () = assert!(size_of::<Prefix>() == 18);

/// A key of a table.
pub(crate) trait Key: Listed {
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
        if n == self.all.capacity() {
            // An eighth, and not as many again: that could be two octets for each entry with
            // nothing in them.
            self.all.reserve_exact((n / 8).max(4));
        }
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
        } else if self.all.capacity() > 64 && self.all.capacity() / 2 > self.all.len() {
            self.all.shrink_to_fit();
        }
    }

    /// Heap octets, but for what the values have.
    ///
    /// Time: O(n).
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
struct Keys<K>(RefCell<Ordered<K>>);

impl<K> Default for Keys<K> {
    fn default() -> Self {
        Keys(RefCell::new(Ordered {
            blocks: BTreeMap::new(),
            len: 0,
            later: Vec::new(),
        }))
    }
}

#[derive(Debug)]
struct Ordered<K> {
    /// The blocks, each under a key that none of its own is before and all of the
    /// block before are.
    blocks: BTreeMap<K, Sorted<K>>,
    /// How many keys are in them.
    len: usize,
    /// Keys that came, or went, since: the last word on each is the last here.
    later: Vec<(K, bool)>,
}

impl<K: Listed> Keys<K> {
    /// Note that `key` is there from now on, or is not.
    fn note(&mut self, key: K, there: bool) {
        let sorted = self.0.get_mut();
        sorted.later.push((key, there));
        if sorted.later.len() >= LATER.max(sorted.len / 4) {
            sorted.settle();
        }
    }

    /// Heap octets, but for what the tree has beside its entries.
    #[cfg(any(test, feature = "profiling"))]
    fn heap_bytes(&self) -> usize {
        let sorted = self.0.borrow();
        let one = |b: &Sorted<K>| b.heap_bytes() + size_of::<(K, Sorted<K>)>();
        let blocks: usize = sorted.blocks.values().map(one).sum();
        blocks + sorted.later.capacity() * size_of::<(K, bool)>()
    }

    /// Those from `from` to `to`.
    fn range(&self, from: Bound<K>, to: Bound<K>) -> Range<'_, K> {
        Range {
            keys: self,
            from: Some(from),
            to,
            some: Vec::new().into_iter(),
        }
    }
}

/// Whether `key` is not after `to`.
fn within<K: Ord>(key: &K, to: Bound<K>) -> bool {
    match to {
        Unbounded => true,
        Included(to) => *key <= to,
        Excluded(to) => *key < to,
    }
}

/// Keys in order, taken a block at a time.
struct Range<'a, K> {
    keys: &'a Keys<K>,
    /// Where the next block begins: `None` once there is none, or none before `to`.
    from: Option<Bound<K>>,
    to: Bound<K>,
    some: std::vec::IntoIter<K>,
}

impl<K: Listed> Iterator for Range<'_, K> {
    type Item = K;

    fn next(&mut self) -> Option<K> {
        if let Some(key) = self.some.next() {
            return Some(key);
        }
        let mut sorted = self.keys.0.borrow_mut();
        sorted.settle();
        let (some, more) = sorted.some_from(self.from?, self.to);
        self.from = some.last().filter(|_| more).map(|k| Excluded(*k));
        self.some = some.into_iter();
        self.some.next()
    }
}

/// Give `put` the keys `there` as `later` has them, both sorted and each key once: with those
/// that came before the last of them, and without those that went. The rest of `later` stays.
fn follow<K: Copy + Ord>(
    there: impl Iterator<Item = K>,
    later: &mut Peekable<impl Iterator<Item = (K, bool)>>,
    mut put: impl FnMut(K),
) {
    for key in there {
        while let Some((k, is)) = later.next_if(|(k, _)| *k < key) {
            if is {
                put(k);
            }
        }
        let word = later.next_if(|(k, _)| *k == key);
        if word.is_none_or(|(_, is)| is) {
            put(key);
        }
    }
}

impl<K: Listed> Ordered<K> {
    /// Put what was noted where it belongs.
    fn settle(&mut self) {
        if self.later.is_empty() {
            return;
        }
        let mut later = std::mem::take(&mut self.later);
        // Stable, so that the last word on a key is its last here, and the one that stays.
        later.sort_by_key(|(k, _)| *k);
        later.dedup_by(|next, last| {
            let again = next.0 == last.0;
            if again {
                *last = *next;
            }
            again
        });
        if later.len() < self.blocks.len() {
            let mut left = &later[..];
            while let Some((first, _)) = left.first() {
                left = self.change(*first, left);
            }
        } else {
            self.merge(&later);
        }
        if later.capacity() <= 2 * LATER {
            later.clear();
            self.later = later;
        }
    }

    /// Make the blocks anew, with `later`, which is sorted and has each key once.
    fn merge(&mut self, later: &[(K, bool)]) {
        let old = std::mem::take(&mut self.blocks);
        self.len = 0;
        let mut blocks = Vec::with_capacity((old.len() * BLOCK + later.len()) / FILL + 1);
        let mut block: Vec<K> = Vec::with_capacity(FILL);
        let mut put = |key: K| {
            if block.len() == FILL {
                blocks.push((block[0], Sorted::of(&block)));
                block.clear();
            }
            block.push(key);
            self.len += 1;
        };
        let mut later = later.iter().copied().peekable();
        for theirs in old.into_values() {
            follow(theirs.iter(), &mut later, &mut put);
        }
        later
            .filter_map(|(k, there)| there.then_some(k))
            .for_each(&mut put);
        if let Some(first) = block.first() {
            blocks.push((*first, Sorted::of(&block)));
        }
        // All at once, so that the nodes of the tree are full.
        self.blocks = blocks.into_iter().collect();
    }

    /// Do what `later` says, sorted and each key once, to the block where the first of it,
    /// `first`, belongs, which is made anew once for all of them. What is left for the
    /// blocks after that one.
    fn change<'a>(&mut self, first: K, later: &'a [(K, bool)]) -> &'a [(K, bool)] {
        let block = self.blocks.range(..=first).next_back();
        let mut label = block.map(|(label, _)| *label);
        let after = (label.map_or(Unbounded, Excluded), Unbounded);
        let next = self.blocks.range(after).next();
        let next = next.map(|(label, block)| (*label, block.len()));
        let its = next.map_or(later.len(), |(next, _)| {
            later.partition_point(|(k, _)| *k < next)
        });
        let (its, left) = later.split_at(its);
        let mut was: Vec<K> = block.map_or_default(|(_, block)| block.iter().collect());
        // Those that come after all others, as they do in a table that is sent in order,
        // leave a full block behind and are a new one.
        if was.last() < Some(&first) && was.len() + its.len() > BLOCK {
            label = None;
            was.clear();
        }
        let mut keys = Vec::with_capacity(was.len() + its.len());
        let mut its = its.iter().copied().peekable();
        self.len -= was.len();
        follow(was.into_iter(), &mut its, |k| keys.push(k));
        keys.extend(its.filter_map(|(k, there)| there.then_some(k)));
        self.len += keys.len();
        if keys.is_empty() {
            label.and_then(|label| self.blocks.remove(&label));
            return left;
        }
        // Few go with the next ones, if there is room. New ones do even if that block is full
        // then, or keys that come backwards would each have a block of their own.
        let most = if label.is_none() { BLOCK } else { FILL };
        if keys.len() < BLOCK / 4
            && let Some((next, _)) = next.filter(|(_, n)| keys.len() + n <= most)
            && let Some(next) = self.blocks.remove(&next)
        {
            keys.extend(next.iter());
        }
        // In as few blocks as it takes.
        let size = keys.len().div_ceil(keys.len().div_ceil(BLOCK));
        for block in keys.chunks(size) {
            let label = label.take().unwrap_or(block[0]);
            self.blocks.insert(label, Sorted::of(block));
        }
        left
    }

    /// The first keys from `from` to `to`, those of one block, and whether there may be more:
    /// none only if there are none. No more of the block is read than up to `to`, as most of
    /// what is asked for is a few keys.
    fn some_from(&self, from: Bound<K>, to: Bound<K>) -> (Vec<K>, bool) {
        let first = match from {
            Unbounded => None,
            // The block it is in, if it is there.
            Included(k) | Excluded(k) => self.blocks.range(..=k).next_back().map(|(l, _)| *l),
        };
        let blocks = (first.map_or(Unbounded, Included), Unbounded);
        for (_, block) in self.blocks.range(blocks) {
            let mut left = block.iter().skip_while(|k| match from {
                Unbounded => false,
                Included(from) => *k < from,
                Excluded(from) => *k <= from,
            });
            let Some(first) = left.next() else {
                continue;
            };
            let most = if to == Unbounded { block.len() } else { 0 };
            let mut keys = Vec::with_capacity(most);
            for key in std::iter::once(first).chain(left) {
                if !within(&key, to) {
                    return (keys, false);
                }
                keys.push(key);
            }
            return (keys, true);
        }
        (Vec::new(), false)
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

    /// Add to `all` what it takes, about, but for what its values have.
    fn memory(&self, all: &mut MemoryUse) {
        let buckets = &self.table.all;
        all.destinations.count += self.len();
        all.destinations.octets += room::<Bucket<K, V>>(buckets.capacity());
        all.destinations.octets += sum(buckets.iter(), buckets.len(), |b| {
            room::<K>(b.keys.capacity()) + room::<V>(b.values.capacity())
        });
        let sorted = self.keys.0.borrow();
        all.order.count += sorted.len;
        all.order.octets += room::<(K, bool)>(sorted.later.capacity());
        all.order.octets += sum_of_first(sorted.blocks.values(), sorted.blocks.len(), |b| {
            block(b.heap_bytes()) + size_of::<(K, Sorted<K>)>()
        });
    }

    fn into_entries(self) -> impl Iterator<Item = (K, V)> {
        (self.table.all.into_iter()).flat_map(|b| b.keys.into_iter().zip(b.values))
    }

    /// Heap octets, but for what the values have.
    ///
    /// Time: O(n).
    #[cfg(feature = "profiling")]
    fn heap_bytes(&self) -> usize {
        self.table.heap_bytes() + self.keys.heap_bytes()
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

    /// The values that are next to each other in the `i`th place of the table, some twenty, or
    /// `None` after the last place. While entries come and go, they may change places.
    ///
    /// Time: O(1).
    pub(crate) fn place_mut(&mut self, i: usize) -> Option<&mut [V]> {
        let (v4, v6) = (&mut self.v4.table.all, &mut self.v6.table.all);
        match i.checked_sub(v4.len()) {
            None => Some(&mut v4[i].values),
            Some(i) => v6.get_mut(i).map(|b| &mut b.values[..]),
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

    /// Add to `all` what it takes, about, but for what its values have.
    ///
    /// Time: O(1).
    pub(crate) fn memory(&self, all: &mut MemoryUse) {
        self.v4.memory(all);
        self.v6.memory(all);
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
    use std::collections::BTreeSet;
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
        let room = m.table.all.capacity();
        assert!(room <= (n + n / 8 + 4).max(2 * n).max(64), "{room} {n}");
        well_formed(&m.keys, model.len());
    }

    /// The blocks are what they should be, of `n` keys in all.
    fn well_formed<K: Listed>(keys: &Keys<K>, n: usize) {
        let sorted = keys.0.borrow();
        assert!(sorted.later.is_empty() && sorted.len == n);
        assert_eq!(sorted.blocks.values().map(Sorted::len).sum::<usize>(), n);
        let mut before = None;
        for (label, block) in &sorted.blocks {
            let block: Vec<_> = block.iter().collect();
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

    /// What is done to keys that are 0 to 3999 to begin with.
    #[derive(Clone, Debug)]
    enum Step {
        /// So many come, or go, one after the other in steps of the third.
        Note(bool, u32, u32, u32),
        /// These are asked for, but no more than so many.
        Range(Bound<u32>, Bound<u32>, usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        let bound = || {
            prop_oneof![
                Just(Unbounded),
                (0..4000u32).prop_map(Included),
                (0..4000u32).prop_map(Excluded),
            ]
        };
        let many = prop_oneof![8 => 1..4u32, 2 => 100..400u32, 1 => 400..3000u32];
        prop_oneof![
            (any::<bool>(), 0..4000u32, many, 1..40u32)
                .prop_map(|(there, k, n, by)| Step::Note(there, k, n, by)),
            (bound(), bound(), prop_oneof![1..300usize, Just(usize::MAX)])
                .prop_map(|(from, to, n)| Step::Range(from, to, n)),
        ]
    }

    /// Keys made by `key`, in the order of what it is given, against a set.
    fn ordered<K: Listed + std::fmt::Debug>(
        steps: Vec<Step>,
        first: u32,
        key: impl Fn(u32) -> K,
    ) -> Result<(), TestCaseError> {
        let mut keys = Keys::default();
        let mut model = BTreeSet::new();
        for k in (0..4000).step_by(usize::try_from(first).unwrap()) {
            keys.note(key(k), true);
            model.insert(key(k));
        }
        for step in steps {
            match step {
                Step::Note(there, k, n, by) => {
                    for k in (0..n).map(|i| key((k + i * by) % 4000)) {
                        keys.note(k, there);
                        if there {
                            model.insert(k);
                        } else {
                            model.remove(&k);
                        }
                    }
                }
                Step::Range(from, to, n) => {
                    let (from, to) = (from.map(&key), to.map(&key));
                    let want = (model.range((from, Unbounded))).take_while(|k| match to {
                        Unbounded => true,
                        Included(to) => **k <= to,
                        Excluded(to) => **k < to,
                    });
                    let want: Vec<_> = want.take(n).copied().collect();
                    prop_assert_eq!(keys.range(from, to).take(n).collect::<Vec<_>>(), want);
                    well_formed(&keys, model.len());
                }
            }
        }
        prop_assert!(keys.range(Unbounded, Unbounded).eq(model.iter().copied()));
        well_formed(&keys, model.len());
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// Prefixes within others, and next to each other, among them.
        #[test]
        fn ipv4_keys_are_an_ordered_set(
            steps in proptest::collection::vec(step(), 0..60),
            first in 1..80u32,
        ) {
            ordered(steps, first, |k| {
                let (addr, len) = (Ipv4Addr::from_bits((k / 4) << 10), [8, 22, 23, 24]);
                let len = len[usize::try_from(k % 4).unwrap()];
                Ipv4Key::new(Prefix::new(addr.into(), len).unwrap()).unwrap()
            })?;
        }

        #[test]
        fn ipv6_keys_are_an_ordered_set(
            steps in proptest::collection::vec(step(), 0..60),
            first in 1..80u32,
        ) {
            ordered(steps, first, |k| {
                if k >= 3000 {
                    return Prefix::Object(k.to_be_bytes());
                }
                let addr = 0x2001_0db8_u128 << 96 | u128::from(k / 4) << 78;
                let len = [32, 50, 64, 128][usize::try_from(k % 4).unwrap()];
                Prefix::new(addr.to_ipv6().into(), len).unwrap()
            })?;
        }
    }

    /// A change encodes one block, and not one more, whatever there is.
    #[test]
    fn a_key_that_comes_or_goes_changes_one_block() {
        let mut keys = Keys::default();
        (0..20_000).for_each(|n| keys.note(key(2 * n), true));
        let blocks = |keys: &Keys<Ipv4Key>| -> Vec<Vec<Ipv4Key>> {
            assert!(keys.range(Unbounded, Unbounded).next().is_some());
            let sorted = keys.0.borrow();
            sorted.blocks.values().map(|b| b.iter().collect()).collect()
        };
        let mut before = blocks(&keys);
        for (n, there) in [(1, true), (20_001, true), (39_999, true), (20_000, false)] {
            keys.note(key(n), there);
            let after = blocks(&keys);
            let other = before.iter().zip(&after).filter(|(a, b)| a != b).count();
            assert_eq!((other, after.len()), (1, before.len()));
            before = after;
        }
    }

    /// The order of a table takes what the documentation says.
    #[test]
    fn an_order_takes_two_octets_a_destination() {
        const N: u32 = 100_000;
        let mut v4 = Keys::default();
        let mut v6 = Keys::default();
        for n in 0..N {
            v4.note(key(3 * n), true);
            let addr = 0x2001_u128 << 112 | u128::from(3 * n) << 80;
            v6.note(Prefix::new(addr.to_ipv6().into(), 48).unwrap(), true);
        }
        let n = usize::try_from(N).unwrap();
        assert_eq!(v4.range(Unbounded, Unbounded).count(), n);
        assert_eq!(v6.range(Unbounded, Unbounded).count(), n);
        let (v4, v6) = (v4.heap_bytes(), v6.heap_bytes());
        assert!(v4 < n * 5 / 2 && v6 < n * 11 / 4, "{v4} {v6}");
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
                let room = m.table.all.capacity() - m.table.all.len();
                assert!(room <= m.table.all.len() / 8 + 1, "{room}");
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
