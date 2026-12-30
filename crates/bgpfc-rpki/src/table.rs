//! The VRPs of one address family: a hash table of which a copy costs next to nothing.
//!
//! A cache has half a million VRPs and more, and tells of a few that changed every some minutes.
//! The set from before stays in use until the new one is whole and with the RIB, so there are
//! two then. They are the same table but for what changed: it is in chunks of about
//! [`IN_CHUNK`] VRPs that copies share, and one that changes copies its chunk first.
//!
//! A VRP is ten octets in it, or twenty-two with an IPv6 prefix, beside those with the same
//! hash and not in a list for its prefix: most prefixes have one.

use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;

use bgpfc_wire::types::Asn;

use crate::index::{Bits, LenMask};

/// One VRP: its prefix, and what it authorises for that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry<K: Bits> {
    network: K::Stored,
    /// As octets, for an [`Asn`] would align the record to four and pad it.
    asn: [u8; 4],
    pub(crate) len: u8,
    pub(crate) max_len: u8,
}

const _: () = assert!(size_of::<Entry<u32>>() == 10);
const _: () = assert!(size_of::<Entry<u128>>() == 22);

impl<K: Bits> Entry<K> {
    pub(crate) fn new(key: K, len: u8, max_len: u8, asn: Asn) -> Entry<K> {
        Entry {
            network: key.stored(),
            asn: asn.0.to_be_bytes(),
            len,
            max_len,
        }
    }

    pub(crate) fn key(&self) -> K {
        K::of_stored(self.network)
    }

    pub(crate) fn asn(&self) -> Asn {
        Asn(u32::from_be_bytes(self.asn))
    }
}

/// What a hash finds in a chunk.
const BUCKETS: usize = 64;

/// How many VRPs a chunk has on average, at the most.
const IN_CHUNK: usize = 16 * BUCKETS;

/// By how many entries a bucket grows.
const STEP: usize = 4;

type Chunk<K> = [Vec<Entry<K>>; BUCKETS];

/// The VRPs of one family.
#[derive(Clone, Debug)]
pub(crate) struct Table<K: Bits> {
    /// A power of two of them, or none.
    chunks: Vec<Arc<Chunk<K>>>,
    len: usize,
    /// VRPs by prefix length.
    of_len: Vec<u32>,
    /// The lengths there are any of.
    present: LenMask,
    /// So that nobody can choose prefixes that all go in one bucket.
    seeds: [u64; 2],
}

impl<K: Bits> Default for Table<K> {
    fn default() -> Self {
        let random = RandomState::new();
        Table {
            chunks: Vec::new(),
            len: 0,
            of_len: Vec::new(),
            present: LenMask::default(),
            seeds: [0u8, 1].map(|n| random.hash_one(n)),
        }
    }
}

/// The two halves of a product folded, which each bit of both factors reaches.
fn fold(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    let low = product & u128::from(u64::MAX);
    // invariant: 64 bits.
    u64::try_from(low ^ product >> 64).unwrap_or_default()
}

/// Which of `chunks` a hash is in, and which bucket there. The latter does not change with the
/// number of chunks.
fn place(hash: u64, chunks: usize) -> (usize, usize) {
    // invariant: less than 64, and less than `chunks`.
    let of = |n: u64| usize::try_from(n).unwrap_or_default();
    let mask = u64::try_from(chunks).unwrap_or(u64::MAX).wrapping_sub(1);
    (of(hash & mask), of(hash >> 58))
}

impl<K: Bits> Table<K> {
    fn hash(&self, key: K, len: u8) -> u64 {
        let [high, low] = key.halves();
        let [a, b] = self.seeds;
        let hash = fold(fold(high ^ a, b ^ u64::from(len)) ^ low, b);
        // As in the tables of the RIB: prefixes one after the other are apart by the same.
        fold(hash, 0x9e37_79b9_7f4a_7c15)
    }

    /// The octets that they take.
    pub(crate) fn octets(&self) -> usize {
        let buckets = self.chunks.iter().flat_map(|c| c.iter());
        let entries: usize = buckets.map(Vec::capacity).sum();
        self.chunks.len() * size_of::<Chunk<K>>() + entries * size_of::<Entry<K>>()
    }

    /// Number of VRPs.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The bucket that the VRPs for `key/len` are in, among others.
    fn bucket(&self, key: K, len: u8) -> &[Entry<K>] {
        let (chunk, bucket) = place(self.hash(key, len), self.chunks.len().max(1));
        self.chunks.get(chunk).map_or(&[], |c| &c[bucket])
    }

    /// The VRPs for exactly `key/len`.
    ///
    /// Time: O(1).
    pub(crate) fn of(&self, key: K, len: u8) -> impl Iterator<Item = &Entry<K>> + Clone + '_ {
        let network = key.stored();
        let all = self.bucket(key, len).iter();
        all.filter(move |e| e.len == len && e.network == network)
    }

    /// Whether `entry` is there.
    ///
    /// Time: O(1).
    pub(crate) fn contains(&self, entry: &Entry<K>) -> bool {
        self.bucket(entry.key(), entry.len).contains(entry)
    }

    /// Add `entry`. `false` if it was there.
    ///
    /// Time: O(1) amortized, and the copy of a chunk if another table has it too.
    pub(crate) fn insert(&mut self, entry: Entry<K>) -> bool {
        if self.contains(&entry) {
            return false;
        }
        if self.len >= self.chunks.len() * IN_CHUNK {
            self.grow();
        }
        let (chunk, bucket) = place(self.hash(entry.key(), entry.len), self.chunks.len());
        push(&mut Arc::make_mut(&mut self.chunks[chunk])[bucket], entry);
        self.len += 1;
        let at = usize::from(entry.len);
        if self.of_len.len() <= at {
            self.of_len.resize(at + 1, 0);
        }
        self.of_len[at] += 1;
        self.present.set(entry.len);
        true
    }

    /// Remove `entry`. `false` if it was not there.
    ///
    /// Time: as [`Table::insert`].
    pub(crate) fn remove(&mut self, entry: &Entry<K>) -> bool {
        let found = self.bucket(entry.key(), entry.len).iter();
        let Some(i) = found.clone().position(|e| e == entry) else {
            return false;
        };
        let (chunk, bucket) = place(self.hash(entry.key(), entry.len), self.chunks.len());
        Arc::make_mut(&mut self.chunks[chunk])[bucket].swap_remove(i);
        self.len -= 1;
        let left = &mut self.of_len[usize::from(entry.len)];
        *left -= 1;
        if *left == 0 {
            // Or the length would be looked for with each route.
            self.present.clear(entry.len);
        }
        true
    }

    /// Twice as many chunks: each becomes two.
    fn grow(&mut self) {
        let n = self.chunks.len();
        let empty = || std::array::from_fn(|_| Vec::new());
        if n == 0 {
            self.chunks.push(Arc::new(empty()));
            return;
        }
        let mut more = Vec::with_capacity(n);
        for i in 0..n {
            let mut two: [Chunk<K>; 2] = [empty(), empty()];
            for (bucket, entries) in self.chunks[i].iter().enumerate() {
                for e in entries {
                    let (to, _) = place(self.hash(e.key(), e.len), 2 * n);
                    push(&mut two[usize::from(to != i)][bucket], *e);
                }
            }
            let [low, high] = two;
            self.chunks[i] = Arc::new(low);
            more.push(Arc::new(high));
        }
        self.chunks.append(&mut more);
    }

    /// The lengths up to `len` that there are VRPs with, shortest first.
    pub(crate) fn lengths(&self, len: u8) -> impl Iterator<Item = u8> + use<K> {
        self.present.up_to(len)
    }

    /// Every VRP, in no particular order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Entry<K>> + '_ {
        self.chunks.iter().flat_map(|c| c.iter().flatten())
    }

    /// The VRPs that `other` does not have.
    ///
    /// Time: O(n), n of them, but for those in chunks that the two share, which cost nothing.
    pub(crate) fn not_in<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a Entry<K>> {
        let shared = self.seeds == other.seeds && self.chunks.len() == other.chunks.len();
        let its = move |i: usize| other.chunks.get(i).filter(|_| shared);
        let differ = self.chunks.iter().enumerate();
        let differ = differ.filter(move |(i, c)| !its(*i).is_some_and(|o| Arc::ptr_eq(c, o)));
        let all = differ.flat_map(|(_, c)| c.iter().flatten());
        all.filter(move |e| !other.contains(e))
    }
}

/// Add to a bucket, which has no room for more than a few that may never come.
fn push<T>(bucket: &mut Vec<T>, new: T) {
    if bucket.len() == bucket.capacity() {
        bucket.reserve_exact(STEP);
    }
    bucket.push(new);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn entry(n: u32) -> Entry<u32> {
        Entry::new(n << 8, 24, 24, Asn(n % 3))
    }

    /// What a copy does not have in common with the one it is of is a chunk for each change.
    #[test]
    fn a_copy_shares_what_does_not_change() {
        // Miri takes a second for a few thousand.
        const ALL: u32 = if cfg!(miri) { 3_000 } else { 100_000 };
        let mut old = Table::default();
        assert!((0..ALL).all(|n| old.insert(entry(n))));
        let len = usize::try_from(ALL).unwrap();
        assert_eq!((old.len(), old.iter().count()), (len, len));
        assert_eq!(old.chunks.len(), len.div_ceil(IN_CHUNK).next_power_of_two());
        let mut new = old.clone();
        assert!(new.remove(&entry(7)) && !new.remove(&entry(7)));
        assert!(new.insert(entry(ALL)) && !new.insert(entry(ALL)));
        let apart = old.chunks.iter().zip(&new.chunks);
        let apart = apart.filter(|(a, b)| !Arc::ptr_eq(a, b)).count();
        assert!((1..=2).contains(&apart), "{apart} chunks");
        assert_eq!(old.not_in(&new).copied().collect::<Vec<_>>(), [entry(7)]);
        assert_eq!(new.not_in(&old).copied().collect::<Vec<_>>(), [entry(ALL)]);
        assert!(old.contains(&entry(7)) && !old.contains(&entry(ALL)));
    }

    /// Whatever order they come in and whatever else is there.
    #[test]
    fn lengths_go_with_their_last_vrp() {
        let mut t = Table::default();
        let of = |len| Entry::<u128>::new(0, len, 128, Asn(1));
        assert!([0, 128, 48].iter().all(|l| t.insert(of(*l))));
        assert_eq!(t.lengths(128).collect::<Vec<_>>(), [0, 48, 128]);
        assert_eq!(t.lengths(127).collect::<Vec<_>>(), [0, 48]);
        assert!(t.remove(&of(48)) && t.remove(&of(0)));
        assert_eq!(t.lengths(128).collect::<Vec<_>>(), [128]);
        assert_eq!((t.of(0, 48).count(), t.of(0, 128).count()), (0, 1));
    }

    /// No bucket has many more than its share, for prefixes one after the other.
    #[test]
    fn buckets_are_even() {
        let mut t = Table::default();
        let all: HashSet<u32> = (0..if cfg!(miri) { 3_000 } else { 60_000 }).collect();
        assert!(all.iter().all(|n| t.insert(entry(*n))));
        let most = t.chunks.iter().flat_map(|c| c.iter().map(Vec::len)).max();
        assert!(most.is_some_and(|n| n < 64), "{most:?}");
    }

    /// Each field with every other at either end, and with octets that differ, so that a lost bit
    /// or a turned order shows.
    fn round_trips<K: Bits + std::fmt::Debug>(keys: [K; 3]) {
        const ASNS: [u32; 3] = [0, u32::MAX, 0x0102_0304];
        let mut all = Vec::new();
        for key in keys {
            for asn in ASNS.map(Asn) {
                for len in [0, K::WIDTH] {
                    for max_len in [len, K::WIDTH] {
                        let e = Entry::new(key, len, max_len, asn);
                        assert_eq!(
                            (e.key(), e.len, e.max_len, e.asn()),
                            (key, len, max_len, asn)
                        );
                        // With `len` at the width, the two maximum lengths are one.
                        if !all.contains(&e) {
                            all.push(e);
                        }
                    }
                }
            }
        }
        // Three keys and AS numbers, and three pairs of length and maximum length.
        assert_eq!(all.len(), 27);
        let mut t = Table::default();
        assert!(all.iter().all(|e| t.insert(*e)));
        assert!(all.iter().all(|e| t.contains(e) && !t.insert(*e)));
        assert!(all.iter().all(|e| t.of(e.key(), e.len).any(|o| o == e)));
        assert!(all.iter().all(|e| t.remove(e) && !t.contains(e)));
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn fields_at_their_ends_come_back() {
        round_trips([0, u32::MAX, 0x0102_0304_u32]);
        round_trips([0, u128::MAX, 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10_u128]);
    }

    /// The octets of a record are in the order of the integers that they are of.
    #[test]
    fn octets_order_as_the_integers_do() {
        let pairs = [
            (0, 1),
            (0xff, 0x100),
            (0x00ff_ffff, 0x0100_0000),
            (0, u32::MAX),
        ];
        for (a, b) in pairs {
            let of = |n: u32| Entry::new(n, 32, 32, Asn(n));
            let (x, y) = (of(a), of(b));
            assert!(x.network < y.network && x.asn < y.asn, "{a} {b}");
            let six = |n: u32| Entry::new(u128::from(n) << 64, 128, 128, Asn(n));
            assert!(six(a).network < six(b).network, "{a} {b}");
        }
    }
}
