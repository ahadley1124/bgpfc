//! The communities of the routes, each list once.
//!
//! A neighbor puts the same communities on many of its routes, whatever their paths: of eight full
//! tables of `RouteViews` the lists take 59 MB with a copy for each set of attributes, and 13 MB
//! once each. So a set of attributes shares its list with the others that have the same. And so it
//! does with attributes that few routes have, such as those of a route reflector. A list of up to
//! four words is in one allocation with the counts of its holders.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::attr_set::{Apart, AttrSet};
use crate::memory::{Use, sum_of_first};

/// The three kinds of communities, as they are in an UPDATE but sorted: one or more.
///
/// A word for each community, two for each extended and three for each large one. How many
/// there are of the first two kinds the counts say; the rest are large ones.
#[derive(Debug)]
pub(crate) enum Lists {
    /// No more than [`SHORT`] words, which are where the address of others would be.
    Short {
        len: u8,
        counts: [u16; 2],
        words: [u32; SHORT],
    },
    Long {
        counts: [u16; 2],
        words: Box<[u32]>,
    },
}

/// The most words that need no allocation of their own.
const SHORT: usize = 4;

const _: () = assert!(size_of::<Lists>() == 24);

impl PartialEq for Lists {
    fn eq(&self, other: &Lists) -> bool {
        self.counts() == other.counts() && self.words() == other.words()
    }
}

impl Eq for Lists {}

impl Hash for Lists {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.counts(), self.words()).hash(state);
    }
}

/// The words of a community of each kind.
pub(crate) const WIDTHS: [usize; 3] = [1, 2, 3];

impl Lists {
    /// Of `words`, which `ends` says where each kind ends in: `None` if there are none.
    pub(crate) fn new(words: Vec<u32>, ends: [usize; 2]) -> Option<Lists> {
        // invariant: a message has at most 65535 octets (RFC 8654 §4); policy adds what the
        // configuration spells out, and a filter that goes round in a loop no more than
        // `PathAttrs::is_oversized` lets through.
        let count = |n| u16::try_from(n).expect("invariant: fewer than 65536 communities");
        let counts = [count(ends[0]), count((ends[1] - ends[0]) / WIDTHS[1])];
        match words.len() {
            0 => None,
            n @ 1..=SHORT => {
                let mut short = [0; SHORT];
                short[..n].copy_from_slice(&words);
                Some(Lists::Short {
                    // invariant: four at the most.
                    len: u8::try_from(n).unwrap_or_default(),
                    counts,
                    words: short,
                })
            }
            _ => Some(Lists::Long {
                counts,
                words: words.into(),
            }),
        }
    }

    /// How many there are of the first two kinds.
    fn counts(&self) -> [u16; 2] {
        match self {
            Lists::Short { counts, .. } | Lists::Long { counts, .. } => *counts,
        }
    }

    /// Each kind, in words.
    ///
    /// Time: O(1).
    pub(crate) fn each(&self) -> [&[u32]; 3] {
        // invariant: the words are as many as the counts say.
        let counts = self.counts().map(usize::from);
        let (first, rest) = self.words().split_at(counts[0]);
        let (second, third) = rest.split_at(counts[1] * WIDTHS[1]);
        [first, second, third]
    }

    /// All of them, in words.
    ///
    /// Time: O(1).
    pub(crate) fn words(&self) -> &[u32] {
        match self {
            // invariant: `len` is that of an array it was made with.
            Lists::Short { len, words, .. } => &words[..usize::from(*len)],
            Lists::Long { words, .. } => words,
        }
    }

    /// Octets of an allocation of its own, if it has one.
    ///
    /// Time: O(1).
    pub(crate) fn heap_bytes(&self) -> usize {
        match self {
            Lists::Short { .. } => 0,
            Lists::Long { words, .. } => size_of_val(&**words),
        }
    }
}

/// The lists that sets of attributes have, each once.
#[derive(Debug, Default)]
pub(crate) struct ListPool {
    all: HashSet<Arc<Apart>>,
    /// Sets of attributes that came and went since the last sweep.
    changes: usize,
}

impl ListPool {
    /// Have `attrs`, unless somebody else has them already, share their communities and their
    /// rare attributes with others.
    ///
    /// Time: O(a), a the size of those.
    pub(crate) fn share(&mut self, attrs: &mut Arc<AttrSet>) {
        let Some(set) = Arc::get_mut(attrs) else {
            return;
        };
        if let Some(lists) = set.lists_mut() {
            self.one(lists);
        }
        if let Some(rare) = set.rare_mut() {
            self.one(rare);
        }
    }

    /// Have `own` be the one that is there, if there is an equal one.
    fn one(&mut self, own: &mut Arc<Apart>) {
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

    /// The lists, those of rare attributes among them, and what they take, about.
    ///
    /// Time: O(1).
    pub(crate) fn memory(&self) -> Use {
        let table = self.all.capacity() * (size_of::<usize>() + 1);
        Use {
            count: self.all.len(),
            // They lie in the order of their hashes, which is none.
            octets: table + sum_of_first(self.all.iter(), self.all.len(), |a| a.octets()),
        }
    }

    /// Heap octets.
    ///
    /// Time: O(n).
    /// Without what rare attributes take.
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        // The list, and the counts of its holders.
        let words = |l: &Arc<Apart>| l.lists().map_or(0, Lists::heap_bytes);
        let one = |l: &Arc<Apart>| size_of::<Apart>() + 16 + words(l);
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
    use bgpfc_wire::types::{Asn, RouterId};
    use bgpfc_wire::update::UpdateMessage;

    use super::*;
    use crate::attrs::PathAttrs;
    use crate::pool::AttrPool;
    use crate::reflection::Reflection;

    /// Lists of every length, and with the same words in other kinds, are what was put in and
    /// like no other, whether they have an allocation of their own or not.
    #[test]
    fn short_lists_are_as_long_ones() {
        let mut all = Vec::new();
        for n in 1..=9u32 {
            for first in 0..=n {
                for second in (0..=n - first).step_by(WIDTHS[1]) {
                    let third = n - first - second;
                    if !third.is_multiple_of(3) {
                        continue;
                    }
                    let words: Vec<u32> = (0..n).collect();
                    let ends = [first, first + second].map(|n| usize::try_from(n).unwrap());
                    let list = Lists::new(words.clone(), ends).unwrap();
                    assert_eq!(list.words(), words);
                    let each = [
                        &words[..ends[0]],
                        &words[ends[0]..ends[1]],
                        &words[ends[1]..],
                    ];
                    assert_eq!(list.each(), each);
                    assert_eq!(list.heap_bytes(), if n > 4 { 4 * words.len() } else { 0 });
                    assert_eq!(Lists::new(words, ends).as_ref(), Some(&list));
                    all.push(list);
                }
            }
        }
        // One that ends in zeros is not the shorter one. That of one zero is there already.
        all.extend((1..=6).map(|n| Lists::new(vec![0; n], [n, n]).unwrap()));
        let n = all.len();
        assert_eq!(all.into_iter().collect::<HashSet<_>>().len(), n - 1);
        assert_eq!(Lists::new(Vec::new(), [0, 0]), None);
    }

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

    /// Sets with the same rare attributes have them once, and with others at least the same
    /// communities. A label is of one route alone.
    #[test]
    fn rare_attributes_are_there_once_too() {
        let mut pool: AttrPool = AttrPool::default();
        let set = |n: u32| {
            let mut a = PathAttrs::from_update(&UpdateMessage::default(), NextHop::None);
            a.as_path = AsPath::sequence(&[Asn(n)]);
            a.communities = [Community(1)].into();
            match n % 3 {
                0 => a.nlri_rest = n.to_be_bytes().into(),
                r => {
                    a.reflection = Some(Box::new(Reflection {
                        originator: RouterId::new(r),
                        ..Reflection::default()
                    }));
                }
            }
            a
        };
        let all: Vec<_> = (1..300).map(|n| pool.intern(set(n))).collect();
        // The communities, and those of two originators.
        assert_eq!((pool.len(), pool.lists().len()), (299, 3));
        for (n, a) in (1..).zip(&all) {
            assert_eq!(a.unpack(), set(n));
        }
    }
}
