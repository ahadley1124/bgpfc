//! The communities of the routes, each list once.
//!
//! A neighbor puts the same communities on many of its routes, whatever their paths: of eight full
//! tables of `RouteViews` the lists take 59 MB with a copy for each set of attributes, and 13 MB
//! once each. So a set of attributes shares its list with the others that have the same.

use std::collections::HashSet;
use std::sync::Arc;

use crate::attr_set::AttrSet;
use crate::memory::{Use, block, sum_of_first};

/// The three kinds of communities, as they are in an UPDATE but sorted: one or more.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) struct Lists {
    /// How many there are of the first two kinds; the rest are large ones.
    counts: [u16; 2],
    /// A word for each community, two for each extended and three for each large one.
    words: Box<[u32]>,
}

/// The words of a community of each kind.
pub(crate) const WIDTHS: [usize; 3] = [1, 2, 3];

impl Lists {
    /// Of `words`, which `ends` says where each kind ends in: `None` if there are none.
    pub(crate) fn new(words: &[u32], ends: [usize; 2]) -> Option<Arc<Lists>> {
        // invariant: a message has at most 65535 octets (RFC 8654 §4); policy adds what the
        // configuration spells out, and a filter that goes round in a loop no more than
        // `PathAttrs::is_oversized` lets through.
        let count = |n| u16::try_from(n).expect("invariant: fewer than 65536 communities");
        let counts = [count(ends[0]), count((ends[1] - ends[0]) / WIDTHS[1])];
        (!words.is_empty()).then(|| {
            Arc::new(Lists {
                counts,
                words: words.into(),
            })
        })
    }

    /// Each kind, in words.
    ///
    /// Time: O(1).
    pub(crate) fn each(&self) -> [&[u32]; 3] {
        // invariant: the words are as many as the counts say.
        let (first, rest) = self.words.split_at(self.counts[0].into());
        let (second, third) = rest.split_at(usize::from(self.counts[1]) * WIDTHS[1]);
        [first, second, third]
    }

    /// All of them, in words.
    ///
    /// Time: O(1).
    pub(crate) fn words(&self) -> &[u32] {
        &self.words
    }
}

/// The lists that sets of attributes have, each once.
#[derive(Debug, Default)]
pub(crate) struct ListPool {
    all: HashSet<Arc<Lists>>,
    /// Sets of attributes that came and went since the last sweep.
    changes: usize,
}

impl ListPool {
    /// Have `attrs`, unless somebody else has them already, share their list with others.
    ///
    /// Time: O(a), a the size of the list.
    pub(crate) fn share(&mut self, attrs: &mut Arc<AttrSet>) {
        let Some(own) = Arc::get_mut(attrs).and_then(AttrSet::lists_mut) else {
            return;
        };
        if let Some(there) = self.all.get(own) {
            *own = Arc::clone(there);
        } else {
            self.all.insert(Arc::clone(own));
        }
    }

    /// A set of attributes came or went. Lists that no set has any more go once as many have
    /// as there are lists, and some.
    ///
    /// Time: O(1) amortized.
    pub(crate) fn note_change(&mut self) {
        self.changes += 1;
        if self.changes > self.all.len() + 1024 {
            self.all.retain(|l| Arc::strong_count(l) > 1);
            if self.all.capacity() > 4 * self.all.len() {
                self.all.shrink_to_fit();
            }
            self.changes = 0;
        }
    }

    /// The lists, and what they take, about.
    ///
    /// Time: O(1).
    pub(crate) fn memory(&self) -> Use {
        // The list, with the counts of its holders, and its words apart.
        let one = |l: &Arc<Lists>| block(size_of::<Lists>() + 16) + block(size_of_val(&*l.words));
        let table = self.all.capacity() * (size_of::<usize>() + 1);
        Use {
            count: self.all.len(),
            // They lie in the order of their hashes, which is none.
            octets: table + sum_of_first(self.all.iter(), self.all.len(), one),
        }
    }

    /// Heap octets.
    ///
    /// Time: O(n).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        // The list, and the counts of its holders.
        let one = |l: &Arc<Lists>| size_of::<Lists>() + 16 + size_of_val(&*l.words);
        self.all.iter().map(one).sum::<usize>() + self.all.capacity() * (size_of::<usize>() + 1)
    }

    /// How many there are.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.all.len()
    }
}

#[cfg(test)]
mod tests {
    use bgpfc_wire::as_path::AsPath;
    use bgpfc_wire::community::Community;
    use bgpfc_wire::mp::NextHop;
    use bgpfc_wire::types::Asn;
    use bgpfc_wire::update::UpdateMessage;

    use crate::attrs::PathAttrs;
    use crate::pool::AttrPool;

    /// Sets with other paths and the same communities have one list, which goes some time after
    /// the last of them.
    #[test]
    fn a_list_is_there_once_and_as_long_as_a_set_has_it() {
        let mut pool: AttrPool = AttrPool::default();
        let set = |path: u32, c: u32| PathAttrs {
            as_path: AsPath::sequence(&[Asn(path)]),
            communities: [Community(c), Community(c + 1)].into(),
            ..PathAttrs::from_update(&UpdateMessage::default(), NextHop::None)
        };
        let all: Vec<_> = (0..3000).map(|n| pool.intern(set(n, n % 10 * 2))).collect();
        assert_eq!((pool.len(), pool.lists().len()), (3000, 10));
        for (n, a) in (0..).zip(&all) {
            assert_eq!(a.unpack(), set(n, n % 10 * 2));
        }
        // Those with one of them alone stay.
        let mut last = Vec::new();
        for (n, a) in all.into_iter().enumerate() {
            if n % 10 == 7 {
                last.push(a);
            } else {
                pool.release(a);
            }
        }
        for n in 5000..5600 {
            let a = pool.intern(set(n, 14));
            pool.release(a);
        }
        assert_eq!((pool.len(), pool.lists().len()), (300, 1));
        for a in last {
            pool.release(a);
        }
        assert_eq!((pool.len(), pool.lists().len()), (0, 0));
    }
}
