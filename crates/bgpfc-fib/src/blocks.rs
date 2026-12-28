//! A map in order whose entries take little more than their own octets.
//!
//! A node of the standard library's B-tree has room for eleven entries and is about
//! two thirds full, so that a route of nine octets takes sixteen in one. Here the
//! entries are in blocks of up to [`BLOCK`], the keys in one vector and the values in
//! another beside it, with nothing between them for alignment. A small B-tree finds the
//! block, and a binary search the entry in it.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};

/// The most entries of a block. An insert or a removal moves so many at the most, or
/// the like of them once more where a block is cut in two or joined with another.
const BLOCK: usize = 128;

/// The entries a block has room made for at once, and so the most room that a table
/// filled in order leaves unused.
const ROOM: usize = BLOCK / 8;

/// A block that a removal leaves with fewer entries is joined with one beside it, if there
/// is one. A new block starts with fewer, but only where those beside it are full: of two
/// that follow one another only one ever has so few.
const FEW: usize = BLOCK / 4;

/// Two blocks are joined to one if that has no more entries: it is then neither cut
/// again soon nor joined again soon.
const JOINED: usize = BLOCK * 3 / 4;

/// Entries that follow one another, the keys in order.
#[derive(Debug)]
struct Block<K, V> {
    keys: Vec<K>,
    /// The value of each key, at its place.
    values: Vec<V>,
}

impl<K, V> Block<K, V> {
    /// None, and no memory either.
    const fn new() -> Block<K, V> {
        Block {
            keys: Vec::new(),
            values: Vec::new(),
        }
    }

    fn insert(&mut self, at: usize, key: K, value: V) {
        if self.keys.len() == self.keys.capacity() {
            self.keys.reserve_exact(ROOM);
            self.values.reserve_exact(ROOM);
        }
        self.keys.insert(at, key);
        self.values.insert(at, value);
    }

    fn remove(&mut self, at: usize) -> V {
        self.keys.remove(at);
        let value = self.values.remove(at);
        if self.keys.capacity() - self.keys.len() >= 2 * ROOM {
            self.shrink();
        }
        value
    }

    /// Take the entries from `at` on out of it.
    fn split_off(&mut self, at: usize) -> Block<K, V> {
        let rest = Block {
            keys: self.keys.split_off(at),
            values: self.values.split_off(at),
        };
        self.shrink();
        rest
    }

    /// Append `next`, whose keys all come after its own.
    fn append(&mut self, mut next: Block<K, V>) {
        self.keys.reserve_exact(next.keys.len());
        self.values.reserve_exact(next.values.len());
        self.keys.append(&mut next.keys);
        self.values.append(&mut next.values);
    }

    /// Give back the room it does not use.
    fn shrink(&mut self) {
        self.keys.shrink_to_fit();
        self.values.shrink_to_fit();
    }
}

/// Values by key, in the order of the keys.
#[derive(Debug)]
pub(crate) struct Blocks<K, V> {
    /// The blocks, none of them empty, each under a label: a key that none of its own
    /// is before, and that all of the block before are.
    blocks: BTreeMap<K, Block<K, V>>,
    len: usize,
}

impl<K, V> Default for Blocks<K, V> {
    fn default() -> Self {
        Blocks {
            blocks: BTreeMap::new(),
            len: 0,
        }
    }
}

impl<K: Copy + Ord, V: Copy> Blocks<K, V> {
    /// How many entries there are.
    ///
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Time: O(1).
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Time: O(log n).
    pub(crate) fn get(&self, key: K) -> Option<V> {
        let (_, block) = self.blocks.range(..=key).next_back()?;
        let at = block.keys.binary_search(&key).ok()?;
        block.values.get(at).copied()
    }

    /// Have `key` stand for `value`; what it stood for before.
    ///
    /// Time: O(log n), and one block moved.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let Some((&label, block)) = self.blocks.range_mut(..=key).next_back() else {
            self.insert_between(None, key, value);
            return None;
        };
        let at = match block.keys.binary_search(&key) {
            Ok(at) => return Some(std::mem::replace(&mut block.values[at], value)),
            Err(at) => at,
        };
        if at == BLOCK {
            self.insert_between(Some(label), key, value);
            return None;
        }
        self.len += 1;
        if block.keys.len() < BLOCK {
            block.insert(at, key, value);
            return None;
        }
        let cut = BLOCK / 2;
        let mut second = block.split_off(cut);
        if at < cut {
            block.insert(at, key, value);
        } else {
            second.insert(at - cut, key, value);
        }
        self.blocks.insert(second.keys[0], second);
        None
    }

    /// [`Blocks::insert`] for a key after all of the block under `label`, which is full, or
    /// before every block for `None`. It goes to the block that comes next, which is under it
    /// from now on, or if that is full too to a new one. So a table filled in order, or a part
    /// of one, leaves full blocks behind, and none has a block for each key.
    fn insert_between(&mut self, label: Option<K>, key: K, value: V) {
        let from = label.map_or(Unbounded, Excluded);
        let next = self.blocks.range((from, Unbounded)).next();
        let next = next.filter(|(_, b)| b.keys.len() < BLOCK).map(|(l, _)| *l);
        let next = next.and_then(|l| self.blocks.remove(&l));
        let mut block = next.unwrap_or_else(Block::new);
        block.insert(0, key, value);
        self.blocks.insert(key, block);
        self.len += 1;
    }

    /// Forget `key`; what it stood for.
    ///
    /// Time: O(log n), and one block moved.
    pub(crate) fn remove(&mut self, key: K) -> Option<V> {
        let (&label, block) = self.blocks.range_mut(..=key).next_back()?;
        let at = block.keys.binary_search(&key).ok()?;
        let value = block.remove(at);
        let left = block.keys.len();
        self.len -= 1;
        if left < FEW {
            self.join(label);
        }
        Some(value)
    }

    /// Put the block under `label`, which has few entries, together with the one after
    /// it, or before it if it is the last. If that is too much for one, they are two
    /// again, with half of it each.
    fn join(&mut self, label: K) {
        let after = self.blocks.range((Excluded(label), Unbounded)).next();
        let before = || self.blocks.range(..label).next_back();
        let (first, second) = if let Some((next, _)) = after {
            (label, *next)
        } else if let Some((previous, _)) = before() {
            (*previous, label)
        } else {
            // The only one: it stays, unless it is empty.
            if self.is_empty() {
                self.blocks.clear();
            }
            return;
        };
        let Some(rest) = self.blocks.remove(&second) else {
            return;
        };
        let Some(block) = self.blocks.get_mut(&first) else {
            return;
        };
        block.append(rest);
        if block.keys.len() > JOINED {
            let second = block.split_off(block.keys.len() / 2);
            self.blocks.insert(second.keys[0], second);
        }
    }

    /// The entries after `from`, or all for `None`, in order.
    ///
    /// Time: O(log n), and each entry O(1), but O(log n) for the first of a block.
    pub(crate) fn after(&self, from: Option<K>) -> After<'_, K, V> {
        let first = from.and_then(|k| self.blocks.range(..=k).next_back());
        let (label, keys, values) = match (from, first) {
            (Some(from), Some((label, block))) => {
                let skipped = block.keys.partition_point(|k| *k <= from);
                let (keys, values) = (&block.keys[skipped..], &block.values[skipped..]);
                (Some(*label), keys, values)
            }
            // Nothing is before the first block.
            _ => (None, [].as_slice(), [].as_slice()),
        };
        After {
            blocks: &self.blocks,
            label,
            some: keys.iter().zip(values),
        }
    }
}

/// The entries of [`Blocks::after`].
pub(crate) struct After<'a, K, V> {
    blocks: &'a BTreeMap<K, Block<K, V>>,
    /// The block that `some` is of; `None` before the first.
    label: Option<K>,
    /// What is left of it.
    some: std::iter::Zip<std::slice::Iter<'a, K>, std::slice::Iter<'a, V>>,
}

impl<K: Copy + Ord, V: Copy> Iterator for After<'_, K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<(K, V)> {
        loop {
            if let Some((key, value)) = self.some.next() {
                return Some((*key, *value));
            }
            // Looked for only now: a page of a listing, or of a reconcile, may end before.
            let (label, block) = match self.label {
                None => self.blocks.first_key_value(),
                Some(label) => self.blocks.range((Excluded(label), Unbounded)).next(),
            }?;
            self.label = Some(*label);
            self.some = block.keys.iter().zip(&block.values);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::*;

    impl<K: Copy + Ord + std::fmt::Debug, V: Copy> Blocks<K, V> {
        /// That it is as its fields say, no two blocks beside each other have few entries,
        /// and none has much room.
        fn check(&self) {
            let mut before = None;
            let mut len = 0;
            let mut few = false;
            for (label, block) in &self.blocks {
                let keys = &block.keys;
                assert_eq!(keys.len(), block.values.len());
                assert!((1..=BLOCK).contains(&keys.len()));
                assert!(keys.len() >= FEW || !few);
                few = keys.len() < FEW;
                assert!(before < Some(*label) && *label <= keys[0]);
                assert!(keys.is_sorted_by(|a, b| a < b));
                assert!(keys.capacity() < keys.len() + 2 * ROOM);
                assert!(block.values.capacity() < keys.len() + 2 * ROOM);
                before = keys.last().copied();
                len += keys.len();
            }
            assert_eq!(self.len, len);
            assert_eq!(self.is_empty(), len == 0);
        }
    }

    /// Entries for several blocks, fewer under Miri.
    const MANY: u32 = if cfg!(miri) { 600 } else { 10_000 };

    #[test]
    fn filled_in_order_the_blocks_are_full() {
        for backwards in [false, true] {
            let mut blocks = Blocks::default();
            for i in 0..MANY {
                let key = if backwards { MANY - i } else { i };
                assert_eq!(blocks.insert(key, i), None);
            }
            blocks.check();
            let few = usize::try_from(MANY).unwrap().div_ceil(BLOCK);
            assert_eq!(blocks.blocks.len(), few);
            let room: usize = (blocks.blocks.values())
                .map(|b| b.keys.capacity() - b.keys.len())
                .sum();
            assert!(room < ROOM, "{room}");
        }
    }

    /// Keys that come backwards after a full block share blocks, as any do.
    #[test]
    fn filled_backwards_between_two_blocks() {
        let mut blocks = Blocks::default();
        let full = u32::try_from(BLOCK).unwrap();
        for key in (0..full).chain(2 * MANY..2 * MANY + full) {
            blocks.insert(key, key);
        }
        for key in (MANY..2 * MANY).rev() {
            blocks.insert(key, key);
        }
        blocks.check();
        assert_eq!(blocks.blocks.len(), blocks.len().div_ceil(BLOCK));
    }

    #[test]
    fn what_is_left_after_removals_is_in_few_blocks() {
        let mut blocks = Blocks::default();
        for key in 0..MANY {
            blocks.insert(key, key);
        }
        // One of sixteen stays, wherever it is.
        for key in (0..MANY).filter(|k| k % 16 != 0) {
            assert_eq!(blocks.remove(key), Some(key));
            assert_eq!(blocks.remove(key), None);
        }
        blocks.check();
        assert!(blocks.blocks.len() <= blocks.len().div_ceil(FEW));
        let left: Vec<u32> = blocks.after(None).map(|(k, _)| k).collect();
        assert_eq!(left, (0..MANY).step_by(16).collect::<Vec<_>>());
        for key in left.into_iter().rev() {
            assert_eq!(blocks.remove(key), Some(key));
            blocks.check();
        }
        assert!(blocks.blocks.is_empty());
        assert_eq!(blocks.after(None).next(), None);
        assert_eq!(blocks.after(Some(3)).next(), None);
    }

    /// Something to do: insert or remove so many keys from one on, each so far from the
    /// one before.
    #[derive(Clone, Debug)]
    struct Run {
        insert: bool,
        from: u16,
        step: i16,
        count: u16,
    }

    /// The keys are of a small range, so that runs meet.
    const KEYS: u16 = 2048;

    fn run() -> impl Strategy<Value = Run> {
        (any::<bool>(), 0..KEYS, -40..40i16, 1..400u16).prop_map(|(insert, from, step, count)| {
            Run {
                insert,
                from,
                step,
                count,
            }
        })
    }

    impl Run {
        fn keys(&self) -> impl Iterator<Item = u16> + use<> {
            let Run { from, step, .. } = *self;
            (0..self.count).scan(from, move |key, _| {
                let this = *key;
                *key = key.wrapping_add_signed(step) % KEYS;
                Some(this)
            })
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: if cfg!(miri) { 4 } else { 512 },
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// It is the map that the standard library's is.
        #[test]
        fn it_is_a_map(
            runs in prop::collection::vec(run(), 1..if cfg!(miri) { 8 } else { 40 }),
            asked in prop::collection::vec(0..KEYS, 8),
        ) {
            let (mut blocks, mut model) = (Blocks::default(), BTreeMap::new());
            let mut value = 0u32;
            for run in &runs {
                for key in run.keys() {
                    value += 1;
                    if run.insert {
                        prop_assert_eq!(blocks.insert(key, value), model.insert(key, value));
                    } else {
                        prop_assert_eq!(blocks.remove(key), model.remove(&key));
                    }
                }
                blocks.check();
                prop_assert_eq!(blocks.len(), model.len());
                prop_assert!(blocks.after(None).eq(model.iter().map(|(k, v)| (*k, *v))));
                for key in &asked {
                    prop_assert_eq!(blocks.get(*key), model.get(key).copied());
                    let after = model.range((Excluded(*key), Unbounded));
                    prop_assert!(blocks.after(Some(*key)).eq(after.map(|(k, v)| (*k, *v))));
                }
            }
            // All of it goes, from the place of the first key asked for on.
            let mut keys: Vec<u16> = model.keys().copied().collect();
            let middle = keys.partition_point(|k| *k < asked[0]);
            keys.rotate_left(middle);
            for key in keys {
                prop_assert_eq!(blocks.remove(key), model.remove(&key));
            }
            blocks.check();
            prop_assert!(blocks.is_empty() && blocks.blocks.is_empty());
        }
    }
}
