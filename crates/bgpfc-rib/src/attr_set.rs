//! The attributes of a route as the RIB keeps them.
//!
//! A full table has a set for every five or six of its routes, so what a set
//! takes is, after the routes themselves, most of what the table does; and
//! route selection reads the sets of a million destinations, each a wait for
//! main memory. An [`AttrSet`] is therefore one allocation, with what route
//! selection asks for first and the path after that:
//! some seventy octets, the counts of its [`Arc`] included. The communities are apart, as many
//! sets have the same (`lists.rs`), and so is what few routes
//! have. [`PathAttrs`] is the same with a field for each attribute, for
//! making and changing one.

use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use bgpfc_wire::aigp::Aigp;
use bgpfc_wire::as_path::PathRef;
use bgpfc_wire::attribute::{Aggregator, Origin, Partial, code};
use bgpfc_wire::bgpsec::Signed;
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::encap::Encap;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::types::{Asn, RouterId};

use crate::attrs::{Chunks, Forward, Marks, OriginSaid, PathAttrs, UnknownAttribute, drops};
use crate::extra::Extra;
use crate::lists::{Lists, WIDTHS};
use crate::memory::block;
use crate::nexthop::{KERNELS, Target};
use crate::pool::Place;
use crate::reflection::Reflection;

/// The path attributes of a route, packed. Equal ones are equal attributes,
/// as [`PathAttrs::normalise`] left their lists.
///
/// The type parameter is that of `AttrSet::sized`; there is none but in an
/// `Arc`, of an unsized one.
pub struct AttrSet<W: ?Sized = [u32]> {
    /// The three kinds of communities and the rare attributes, if there are any of those.
    apart: Option<Arc<Apart>>,
    path: u16,
    /// What the path counts for in route selection.
    hops: u16,
    flags: Flags,
    more: More,
    /// Not one of the attributes.
    place: Place,
    /// The `LOCAL_PREF`, which few routes from other ASes have, the next hop, who the route is
    /// only for the customers of, the aggregator, the `AS_PATH`, the MED if it is not zero, and
    /// which attributes have the Partial bit, one after the other: as many words of each as the
    /// flags and the counts say. Then perhaps some more, which mean nothing
    /// ([`AttrSet::sized`]).
    words: W,
}

// Four octets more would be a hundred kilobytes and more for each full table: it is
// twenty, and the first word.
const _: () = assert!(size_of::<AttrSet<[u32; 1]>>() == 24);

/// What is not in the allocation of a set, as others mostly have the same (`lists.rs`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Apart {
    /// Communities alone.
    Lists(Lists),
    /// Attributes that few routes have, and communities if there are any.
    Rare(Box<Rare>),
}

const _: () = assert!(size_of::<Apart>() == size_of::<Lists>());

impl Hash for Apart {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Apart::Lists(lists) => lists.hash(state),
            Apart::Rare(rare) => {
                rare.lists.hash(state);
                let mut w = Chunks::new(state);
                rare.write(&mut w);
                w.flush();
            }
        }
    }
}

impl Apart {
    /// Of `lists`, and `rare` if there is one: `None` without either.
    fn new(lists: Option<Lists>, rare: Option<Rare>) -> Option<Arc<Apart>> {
        let lists = lists.map(|l| Arc::new(Apart::Lists(l)));
        Apart::with(lists, rare)
    }

    /// The same, of lists that others may have.
    fn with(lists: Option<Arc<Apart>>, rare: Option<Rare>) -> Option<Arc<Apart>> {
        match rare {
            None => lists,
            Some(rare) => Some(Arc::new(Apart::Rare(Box::new(Rare { lists, ..rare })))),
        }
    }

    /// What it takes, with the counts of its holders, about: of the rare attributes what each
    /// has apart is left out.
    ///
    /// Time: O(1).
    pub(crate) fn octets(&self) -> usize {
        let own = match self {
            Apart::Lists(l) => block(l.heap_bytes()),
            Apart::Rare(_) => block(size_of::<Rare>()),
        };
        block(size_of::<Apart>() + 2 * size_of::<usize>()) + own
    }

    /// The communities.
    ///
    /// Time: O(1).
    pub(crate) fn lists(&self) -> Option<&Lists> {
        match self {
            Apart::Lists(l) => Some(l),
            Apart::Rare(r) => r.lists.as_ref()?.lists(),
        }
    }
}

impl PartialEq for AttrSet {
    fn eq(&self, other: &AttrSet) -> bool {
        self.numbers() == other.numbers() && self.words == other.words && self.apart == other.apart
    }
}

impl Eq for AttrSet {}

impl<W: ?Sized> AttrSet<W> {
    /// What it has of numbers.
    fn numbers(&self) -> ((Flags, More), (u16, u16)) {
        ((self.flags, self.more), (self.path, self.hops))
    }

    /// Hash it, the others being its own.
    fn feed<H: Hasher>(
        &self,
        words: &[u32],
        lists: [&[u32]; 3],
        rare: Option<&Rare>,
        state: &mut H,
    ) {
        let mut w = Chunks::new(state);
        for n in [self.flags.0, self.path] {
            w.put(&n.to_ne_bytes());
        }
        for n in words {
            w.put(&n.to_ne_bytes());
        }
        for list in lists {
            w.len(list.len());
            for n in list {
                w.put(&n.to_ne_bytes());
            }
        }
        if let Some(r) = rare {
            r.write(&mut w);
        }
        w.flush();
    }
}

/// Attributes that few routes have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rare {
    /// The communities, if there are any: [`Apart::Lists`].
    lists: Option<Arc<Apart>>,
    unknown: Box<[UnknownAttribute]>,
    reflection: Option<Box<Reflection>>,
    aigp: Option<Box<Aigp>>,
    nlri_rest: Box<[u8]>,
    signed: Option<Box<Signed>>,
    extra: Option<Box<Extra>>,
}

/// What makes the attributes a route came with of those that policy made of them: what
/// policy did to them, the other way round. It says nothing of what policy left alone, so
/// that it is the same for most of the sets that one policy changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Undo {
    /// The flags that differ.
    flags: u16,
    /// The Partial bits that differ.
    partial: u8,
    /// What was there, of what is not as it was.
    med: Option<u32>,
    local_pref: Option<u32>,
    /// The words before the path, but for `local_pref`.
    front: Option<Box<[u32]>>,
    path: Option<Box<[u32]>>,
    /// The three kinds of communities.
    lists: [Option<Box<ListUndo>>; 3],
    rare: Option<RareUndo>,
}

/// The rare attributes there were, if there were any.
#[derive(Debug, PartialEq, Eq)]
struct RareUndo(Option<Box<Rare>>);

/// What makes a sorted list of what policy made of it, in words.
#[derive(Debug, PartialEq, Eq, Hash)]
struct ListUndo {
    added: Box<[u32]>,
    removed: Box<[u32]>,
}

impl Hash for Undo {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // But for the rare attributes, which most have alike.
        (self.flags, self.partial, self.med, self.local_pref).hash(state);
        (&self.front, &self.path, &self.lists).hash(state);
    }
}

impl ListUndo {
    /// What makes `received` of `after`, both of members `width` words long. Of one that is
    /// there several times each counts.
    fn new(received: &[u32], after: &[u32], width: usize) -> Option<Box<ListUndo>> {
        let without = |a: &[u32], b: &[u32]| -> Box<[u32]> {
            let mut taken = b.chunks_exact(width).peekable();
            let has = |m: &&[u32]| !takes(&mut taken, m);
            (a.chunks_exact(width).filter(has).flatten().copied()).collect()
        };
        (received != after).then(|| {
            Box::new(ListUndo {
                added: without(after, received),
                removed: without(received, after),
            })
        })
    }

    /// The members of the list received, in order.
    fn members<'a>(&'a self, after: &'a [u32], width: usize) -> impl Iterator<Item = &'a [u32]> {
        let mut added = self.added.chunks_exact(width).peekable();
        let was = move |m: &&[u32]| !takes(&mut added, m);
        let mut left = after.chunks_exact(width).filter(was).peekable();
        let mut gone = self.removed.chunks_exact(width).peekable();
        std::iter::from_fn(move || match (left.peek(), gone.peek()) {
            (Some(a), Some(b)) if a <= b => left.next(),
            (Some(_), None) => left.next(),
            _ => gone.next(),
        })
    }
}

/// Whether the next of `sorted` that is not before `m` is `m`, which it then takes. Asked of
/// one after the other in order, it finds as many of each as there are.
fn takes<'a>(sorted: &mut std::iter::Peekable<impl Iterator<Item = &'a [u32]>>, m: &[u32]) -> bool {
    while sorted.next_if(|n| *n < m).is_some() {}
    sorted.next_if(|n| *n == m).is_some()
}

impl Undo {
    /// What it takes apart from itself, about: the rare attributes are left out.
    ///
    /// Time: O(1).
    pub(crate) fn octets(&self) -> usize {
        let words = |w: &[u32]| block(size_of_val(w));
        let lists = self.lists.iter().flatten();
        let lists =
            lists.map(|l| block(size_of::<ListUndo>()) + words(&l.added) + words(&l.removed));
        let front = [&self.front, &self.path].into_iter().flatten();
        front.map(|w| words(w)).chain(lists).sum()
    }

    /// What makes `received` of `after`.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn new(received: &AttrSet, after: &AttrSet) -> Undo {
        let unless_same = |a: &[u32], b: &[u32]| (a != b).then(|| a.into());
        let (here, there) = (received.lists(), after.lists());
        Undo {
            flags: received.flags.0 ^ after.flags.0,
            partial: received.partial().bits() ^ after.partial().bits(),
            med: Some(received.med_or_0()).filter(|v| *v != after.med_or_0()),
            local_pref: Some(received.local_pref_or_0()).filter(|v| *v != after.local_pref_or_0()),
            front: unless_same(received.front(), after.front()),
            path: unless_same(received.path_words(), after.path_words()),
            lists: std::array::from_fn(|i| ListUndo::new(here[i], there[i], WIDTHS[i])),
            rare: (!alike(received.rare(), after.rare()))
                .then(|| RareUndo(received.own_rare().map(Box::new))),
        }
    }

    /// The set as it was received, `after` being what policy made of it.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn received(&self, after: &AttrSet) -> Arc<AttrSet> {
        let flags = Flags(after.flags.0 ^ self.flags);
        let mut words = Vec::with_capacity(after.words.len() + 8);
        if flags.has(Flags::LOCAL_PREF) {
            words.push(self.local_pref.unwrap_or(after.local_pref_or_0()));
        }
        words.extend_from_slice(self.front.as_deref().unwrap_or(after.front()));
        let path = self.path.as_deref().unwrap_or(after.path_words());
        words.extend_from_slice(path);
        let med = self.med.unwrap_or(after.med_or_0());
        words.extend(word(med));
        words.extend(word((after.partial().bits() ^ self.partial).into()));
        let (lists, reserved) = if self.lists.iter().all(Option::is_none) {
            (after.shared_lists().cloned(), after.has_well_known())
        } else {
            let (mut all, mut ends) = (Vec::new(), [0; 3]);
            for (i, list) in after.lists().into_iter().enumerate() {
                match &self.lists[i] {
                    None => all.extend_from_slice(list),
                    Some(undo) => all.extend(undo.members(list, WIDTHS[i]).flatten()),
                }
                ends[i] = all.len();
            }
            let reserved = all[..ends[0]].iter().any(|c| is_reserved(*c));
            (
                Apart::new(Lists::new(&all, [ends[0], ends[1]]), None),
                reserved,
            )
        };
        let hops = if self.path.is_none() {
            after.hops
        } else {
            count(PathRef::from_words(path).hop_count())
        };
        let rare = self.rare(after).map(Rare::own);
        let head = AttrSet {
            more: More::of(reserved, rare.is_some(), med),
            apart: Apart::with(lists, rare),
            path: count(path.len()),
            hops,
            flags,
            place: Place::default(),
            words: [],
        };
        head.sized(&words)
    }

    /// The rare attributes of the set received, perhaps with other communities.
    fn rare<'a>(&'a self, after: &'a AttrSet) -> Option<&'a Rare> {
        match &self.rare {
            None => after.rare(),
            Some(RareUndo(rare)) => rare.as_deref(),
        }
    }

    /// Whether `received` is what it makes of `after`.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn makes(&self, received: &AttrSet, after: &AttrSet) -> bool {
        let (here, there) = (received.lists(), after.lists());
        received.flags.0 == after.flags.0 ^ self.flags
            && received.partial().bits() == after.partial().bits() ^ self.partial
            && received.med_or_0() == self.med.unwrap_or(after.med_or_0())
            && received.local_pref_or_0() == self.local_pref.unwrap_or(after.local_pref_or_0())
            && received.front() == self.front.as_deref().unwrap_or(after.front())
            && received.path_words() == self.path.as_deref().unwrap_or(after.path_words())
            && (0..3).all(|i| match &self.lists[i] {
                None => here[i] == there[i],
                Some(undo) => (undo.members(there[i], WIDTHS[i]).flatten()).eq(here[i]),
            })
            && alike(received.rare(), self.rare(after))
    }

    /// Whether export asks the same of the set received as of the one after policy: of
    /// the path, whose origin it validates, of where the route is to go, and whether
    /// there is an accumulated metric.
    ///
    /// Time: O(1).
    pub(crate) fn is_alike(&self) -> bool {
        self.path.is_none() && self.rare.is_none() && self.flags & Flags::FORWARD == 0
    }
}

/// What takes a few bits: ORIGIN, which attributes there are, and the marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flags(u16);

impl Flags {
    const ORIGIN: u16 = 0x3;
    /// The value of ORIGIN that no origin has: IGP, and nobody said so
    /// ([`OriginSaid::Nobody`]).
    const NO_ORIGIN: u16 = 0x3;
    const MED: u16 = 1 << 2;
    const LOCAL_PREF: u16 = 1 << 3;
    const ATOMIC: u16 = 1 << 4;
    /// The next hop is an IPv6 one, and has a link-local address with it. The latter without
    /// the former says that there is no next hop at all.
    const V6: u16 = 1 << 5;
    const LINK_LOCAL: u16 = 1 << 6;
    const OUR_MED: u16 = 1 << 7;
    const OUR_NEXT_HOP: u16 = 1 << 8;
    const DISCARD: u16 = 1 << 9;
    const KERNEL: u16 = 1 << 10;
    const NOWHERE: u16 = 1 << 11;
    const PREFERRED: u16 = 1 << 13;
    /// Some attributes have the Partial bit. Which, the word after the lists says: few routes
    /// have any, and nothing on the way to the others is to make room for it.
    const PARTIAL: u16 = 1 << 12;
    const OTC: u16 = 1 << 14;
    const AGGREGATOR: u16 = 1 << 15;
    /// Those of [`AttrSet::forward`].
    const FORWARD: u16 = Flags::DISCARD | Flags::KERNEL | Flags::NOWHERE;

    fn of(a: &PathAttrs) -> Flags {
        let (v6, link_local) = match a.next_hop {
            NextHop::Ipv4(_) => (false, false),
            NextHop::None => (false, true),
            NextHop::Ipv6 { link_local, .. } => (true, link_local.is_some()),
        };
        let bits = [
            (a.med.is_some(), Flags::MED),
            (a.local_pref.is_some(), Flags::LOCAL_PREF),
            (a.atomic_aggregate, Flags::ATOMIC),
            (v6, Flags::V6),
            (link_local, Flags::LINK_LOCAL),
            (a.marks.med, Flags::OUR_MED),
            (a.marks.next_hop, Flags::OUR_NEXT_HOP),
            (
                matches!(
                    a.marks.forward,
                    Forward::Discard | Forward::Given | Forward::Hops | Forward::Overlay
                ),
                Flags::DISCARD,
            ),
            // Two at once are what there is no bit of its own for.
            (
                matches!(
                    a.marks.forward,
                    Forward::Kernel | Forward::Given | Forward::Loose | Forward::Overlay
                ),
                Flags::KERNEL,
            ),
            (
                matches!(
                    a.marks.forward,
                    Forward::Nowhere | Forward::Loose | Forward::Hops | Forward::Overlay
                ),
                Flags::NOWHERE,
            ),
            (a.partial != Partial::NONE, Flags::PARTIAL),
            (a.marks.preferred, Flags::PREFERRED),
            (a.otc.is_some(), Flags::OTC),
            (a.aggregator.is_some(), Flags::AGGREGATOR),
        ];
        let origin = match (a.origin, a.marks.origin) {
            (Origin::Igp, OriginSaid::Nobody) => Flags::NO_ORIGIN,
            (origin, _) => u16::from(origin as u8),
        };
        Flags(
            bits.iter()
                .filter(|(on, _)| *on)
                .fold(origin, |f, (_, bit)| f | bit),
        )
    }

    const fn has(self, bit: u16) -> bool {
        self.0 & bit != 0
    }
}

/// What more there is to say in a bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct More(u8);

impl More {
    /// Whether there is a well-known one among the communities ([`AttrSet::has_well_known`]):
    /// route selection and export ask that of every route.
    const RESERVED: u8 = 1;
    /// There are rare attributes.
    const RARE: u8 = 1 << 1;
    /// The MED has a word, as it is not zero.
    const MED: u8 = 1 << 2;

    fn of(reserved: bool, rare: bool, med: u32) -> More {
        let bit = |on, bit| if on { bit } else { 0 };
        More(bit(reserved, More::RESERVED) | bit(rare, More::RARE) | bit(med != 0, More::MED))
    }

    const fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

/// Whether the community `c` is of those that RFC 1997 reserves for well-known ones,
/// "0xFFFF0000 through 0xFFFFFFFF".
const fn is_reserved(c: u32) -> bool {
    c >= 0xFFFF_0000
}

/// `n` words or members, as [`AttrSet`] counts them.
fn count(n: usize) -> u16 {
    // invariant: a message has at most 65535 octets (RFC 8654 §4), and no
    // list has two of them for a word; policy adds what the configuration
    // spells out, and a filter that goes round in a loop no more than
    // `PathAttrs::is_oversized` lets through.
    u16::try_from(n).expect("invariant: fewer than 65536 words")
}

/// The word for `v`, which zero has none of.
fn word(v: u32) -> Option<u32> {
    (v != 0).then_some(v)
}

/// The high and the low 32 bits.
fn halves(v: u64) -> [u32; 2] {
    // invariant: 32 bits.
    [v >> 32, v & 0xffff_ffff].map(|h| u32::try_from(h).unwrap_or_default())
}

fn words_of(a: Ipv6Addr) -> [u32; 4] {
    let bits = a.to_bits();
    [96, 64, 32, 0].map(|shift| {
        // invariant: 32 bits.
        u32::try_from(bits >> shift & 0xffff_ffff).unwrap_or_default()
    })
}

fn v6_of(words: &[u32]) -> Ipv6Addr {
    Ipv6Addr::from_bits(words.iter().fold(0, |a, w| a << 32 | u128::from(*w)))
}

/// How many words there is room for in an allocation of `n` or a few more: an array has a
/// length that the compiler knows, and with these the C library gives no more than it would for
/// the exact one, up to 61 words.
macro_rules! rooms {
    ($then:ident) => {
        $then!(1 5 9 13 17 21 25 29 33 37 41 45 49 53 57 61 77 93 125 189 253 381 509
            1021 2045 4093 8189 16_381 32_765 65_533)
    };
}

/// Attributes laid out as an [`AttrSet`] has them, in buffers that serve for one after the other:
/// most that come are there already, and need no allocation to be found.
#[derive(Debug, Default)]
pub(crate) struct Layout {
    words: Vec<u32>,
    /// The three kinds of communities, and where the first two end.
    lists: Vec<u32>,
    ends: [usize; 2],
}

/// What a [`Layout`] has not of the attributes laid out in it.
pub(crate) struct Head(AttrSet<[u32; 0]>, Option<Rare>);

/// Attributes that are laid out. They hash as the set that is made of them.
pub(crate) struct LaidOut<'a>(&'a Head, &'a Layout);

impl Hash for LaidOut<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0
            .0
            .feed(&self.1.words, self.1.lists(), self.0.1.as_ref(), state);
    }
}

impl LaidOut<'_> {
    /// Whether `set` is the set that is made of them.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn is(&self, set: &AttrSet) -> bool {
        let LaidOut(Head(head, rare), layout) = self;
        head.numbers() == set.numbers()
            && layout.words == set.words
            && layout.lists() == set.lists()
            && alike(rare.as_ref(), set.rare())
    }
}

impl Layout {
    /// How many words are kept from one to the next at the most.
    const KEPT: usize = 4096;

    fn lists(&self) -> [&[u32]; 3] {
        let (first, rest) = self.lists.split_at(self.ends[0]);
        let (second, third) = rest.split_at(self.ends[1] - self.ends[0]);
        [first, second, third]
    }

    /// Time: O(1).
    pub(crate) fn with<'a>(&'a self, head: &'a Head) -> LaidOut<'a> {
        LaidOut(head, self)
    }

    /// The set of what was laid out last, which left `head`.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn set(&self, Head(mut head, rare): Head) -> Arc<AttrSet> {
        head.apart = Apart::new(Lists::new(&self.lists, self.ends), rare);
        head.sized(&self.words)
    }

    /// Lay out `a`, in place of what there was.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn lay_out(&mut self, mut a: PathAttrs) -> Head {
        a.trim_partial();
        let flags = Flags::of(&a);
        let path = a.as_path.words();
        let Layout { words, lists, ends } = self;
        for buffer in [&mut *words, &mut *lists] {
            buffer.clear();
            buffer.shrink_to(Layout::KEPT);
        }
        words.extend(a.local_pref);
        match a.next_hop {
            NextHop::None => {}
            NextHop::Ipv4(h) => words.push(h.to_bits()),
            NextHop::Ipv6 { global, link_local } => {
                words.extend(words_of(global));
                words.extend(link_local.into_iter().flat_map(words_of));
            }
        }
        words.extend(a.otc.map(|asn| asn.0));
        words.extend((a.aggregator.iter()).flat_map(|a| [a.asn.0, a.address.to_bits()]));
        words.extend(path);
        let med = a.med.unwrap_or(0);
        words.extend(word(med));
        words.extend(word(a.partial.bits().into()));
        words.resize(room(words.len()), 0);
        *ends = [
            a.communities.len(),
            a.communities.len() + WIDTHS[1] * a.ext_communities.len(),
        ];
        lists.extend(a.communities.iter().map(|c| c.0));
        lists.extend((a.ext_communities.iter()).flat_map(|c| halves(u64::from_be_bytes(c.0))));
        lists.extend((a.large_communities.iter()).flat_map(|c| [c.global, c.local1, c.local2]));
        let rare = Rare {
            lists: None,
            unknown: a.unknown,
            reflection: a.reflection,
            aigp: a.aigp,
            nlri_rest: a.nlri_rest,
            signed: a.signed,
            extra: a.extra.filter(|e| **e != Extra::default()),
        };
        let rare = (rare != Rare::default()).then_some(rare);
        let reserved = a.communities.iter().any(|c| is_reserved(c.0));
        let head = AttrSet {
            more: More::of(reserved, rare.is_some(), med),
            // Of the buffer, once there is to be a set.
            apart: None,
            path: count(path.len()),
            hops: count(a.as_path.hop_count()),
            flags,
            place: Place::default(),
            words: [],
        };
        Head(head, rare)
    }
}

impl From<PathAttrs> for Arc<AttrSet> {
    fn from(a: PathAttrs) -> Arc<AttrSet> {
        let mut layout = Layout::default();
        let head = layout.lay_out(a);
        layout.set(head)
    }
}

/// The room that `n` words get.
fn room(n: usize) -> usize {
    macro_rules! first_of {
        ($($n:literal)*) => { [$($n),*] };
    }
    let rooms = rooms!(first_of);
    // invariant: as `count` has it, for a path has four octets for each word.
    let room = rooms.into_iter().find(|room| n <= *room);
    room.expect("invariant: attributes of fewer than 65536 words")
}

impl AttrSet<[u32; 0]> {
    /// The set with `words`, and with zeros up to as many as [`room`] says.
    fn sized(self, words: &[u32]) -> Arc<AttrSet> {
        macro_rules! first_of {
            ($($n:literal)*) => {
                $(if words.len() <= $n {
                    return self.with::<$n>(words);
                })*
            };
        }
        rooms!(first_of);
        // invariant: as `count` has it, for a path has four octets for each word.
        unreachable!("invariant: attributes of fewer than 65536 words")
    }

    // Not inline: the array is on the stack for a moment, and not for those that
    // need a shorter one.
    #[inline(never)]
    fn with<const N: usize>(self, words: &[u32]) -> Arc<AttrSet> {
        let mut all = [0; N];
        all[..words.len()].copy_from_slice(words);
        Arc::new(AttrSet {
            apart: self.apart,
            path: self.path,
            hops: self.hops,
            flags: self.flags,
            more: self.more,
            place: self.place,
            words: all,
        })
    }
}

impl AttrSet {
    /// Where the pool of the routes has it.
    pub(crate) fn place(&self) -> &Place {
        &self.place
    }

    /// How many octets they are in an UPDATE, about.
    ///
    /// Time: O(1), but for a path that is signed and attributes that we do not know.
    pub(crate) fn octets(&self) -> usize {
        let lists = self.shared_lists().and_then(|l| l.lists());
        let lists = lists.map_or(0, |l| size_of_val(l.words()));
        let mut octets = size_of_val(&self.words) + lists;
        if let Some(rare) = self.rare() {
            let unknown = rare.unknown.iter().map(|a| a.value.len());
            let paths = rare.signed.iter().flat_map(|s| &s.path.blocks);
            let signatures = paths.flat_map(|b| &b.signatures);
            let signatures = signatures.map(|s| size_of_val(&s.ski) + s.octets.len());
            octets += rare.nlri_rest.len() + unknown.chain(signatures).sum::<usize>();
        }
        octets
    }

    /// The attributes a field each, to change them.
    #[must_use]
    pub fn unpack(&self) -> PathAttrs {
        PathAttrs {
            origin: self.origin(),
            as_path: self.as_path().to_owned(),
            next_hop: self.next_hop(),
            med: self.med(),
            marks: self.marks(),
            local_pref: self.local_pref(),
            atomic_aggregate: self.atomic_aggregate(),
            aggregator: self.aggregator(),
            communities: self.communities().collect(),
            ext_communities: self.ext_communities().collect(),
            large_communities: self.large_communities().collect(),
            unknown: self.unknown().into(),
            otc: self.otc(),
            reflection: self.reflection().map(|r| Box::new(r.clone())),
            aigp: self.aigp().map(|a| Box::new(a.clone())),
            nlri_rest: self.nlri_rest().into(),
            signed: self.signed().map(|s| Box::new(s.clone())),
            partial: self.partial(),
            extra: self.extra().map(|e| Box::new(e.clone())),
        }
    }

    /// ORIGIN.
    #[must_use]
    pub fn origin(&self) -> Origin {
        // The fourth value is `NO_ORIGIN`.
        u8::try_from(self.flags.0 & Flags::ORIGIN)
            .ok()
            .and_then(Origin::from_u8)
            .unwrap_or(Origin::Igp)
    }

    /// `MULTI_EXIT_DISC`.
    #[must_use]
    pub fn med(&self) -> Option<u32> {
        self.flags.has(Flags::MED).then(|| self.med_or_0())
    }

    /// The same, 0 where there is none (RFC 4271 §9.1.2.2 c)).
    ///
    /// Time: O(1).
    pub(crate) fn med_or_0(&self) -> u32 {
        if self.more.has(More::MED) {
            self.list(self.path.into(), 1)[0]
        } else {
            0
        }
    }

    /// `LOCAL_PREF`.
    #[must_use]
    pub fn local_pref(&self) -> Option<u32> {
        // invariant: the flag says that it is there, before all others.
        (self.flags.has(Flags::LOCAL_PREF)).then(|| self.words[0])
    }

    /// The same, 0 where there is none.
    fn local_pref_or_0(&self) -> u32 {
        self.local_pref().unwrap_or(0)
    }

    /// `ATOMIC_AGGREGATE`.
    #[must_use]
    pub fn atomic_aggregate(&self) -> bool {
        self.flags.has(Flags::ATOMIC)
    }

    /// What our own policy says of the route.
    #[must_use]
    pub fn marks(&self) -> Marks {
        Marks {
            med: self.flags.has(Flags::OUR_MED),
            next_hop: self.flags.has(Flags::OUR_NEXT_HOP),
            forward: self.forward(),
            preferred: self.is_preferred(),
            origin: if self.flags.0 & Flags::ORIGIN == Flags::NO_ORIGIN {
                OriginSaid::Nobody
            } else {
                OriginSaid::Somebody
            },
        }
    }

    /// Whether the route goes before any that is not ([`Marks::preferred`]).
    pub(crate) fn is_preferred(&self) -> bool {
        self.flags.has(Flags::PREFERRED)
    }

    /// The words before the path, but for the `LOCAL_PREF`.
    fn front(&self) -> &[u32] {
        &self.words[self.words_before_next_hop()..self.words_before_path()]
    }

    fn path_words(&self) -> &[u32] {
        self.list(0, self.path.into())
    }

    /// The three kinds of communities, in words.
    fn lists(&self) -> [&[u32]; 3] {
        let lists = self.apart.as_ref().and_then(|a| a.lists());
        lists.map_or([&[]; 3], Lists::each)
    }

    /// The rare attributes, if there are any: most sets are not even asked.
    fn rare(&self) -> Option<&Rare> {
        if !self.more.has(More::RARE) {
            return None;
        }
        match self.apart.as_deref()? {
            Apart::Rare(rare) => Some(rare),
            Apart::Lists(_) => None,
        }
    }

    /// The same, without the communities that are with them.
    fn own_rare(&self) -> Option<Rare> {
        self.rare().map(Rare::own)
    }

    /// The communities, as other sets may have them too.
    fn shared_lists(&self) -> Option<&Arc<Apart>> {
        self.rare()
            .map_or(self.apart.as_ref(), |r| r.lists.as_ref())
    }

    /// The same, for another equal one to take its place.
    pub(crate) fn lists_mut(&mut self) -> Option<&mut Arc<Apart>> {
        if !self.more.has(More::RARE) {
            return self.apart.as_mut();
        }
        match Arc::get_mut(self.apart.as_mut()?)? {
            Apart::Rare(rare) => rare.lists.as_mut(),
            Apart::Lists(_) => None,
        }
    }

    /// The rare attributes, for other equal ones to take their place, if others may have the
    /// same: what is of one route alone, a label or a signed path, nobody has again.
    pub(crate) fn rare_mut(&mut self) -> Option<&mut Arc<Apart>> {
        let rare = self.rare()?;
        if !rare.nlri_rest.is_empty() || rare.signed.is_some() {
            return None;
        }
        self.apart.as_mut()
    }

    /// Whether packets go by it, and how.
    #[must_use]
    pub fn forward(&self) -> Forward {
        const GIVEN: u16 = Flags::DISCARD | Flags::KERNEL;
        const LOOSE: u16 = Flags::NOWHERE | Flags::KERNEL;
        const HOPS: u16 = Flags::NOWHERE | Flags::DISCARD;
        match self.flags.0 & Flags::FORWARD {
            GIVEN => Forward::Given,
            LOOSE => Forward::Loose,
            HOPS => Forward::Hops,
            Flags::FORWARD => Forward::Overlay,
            Flags::DISCARD => Forward::Discard,
            Flags::KERNEL => Forward::Kernel,
            Flags::NOWHERE => Forward::Nowhere,
            _ => Forward::NextHop,
        }
    }

    /// How many words the next hop takes.
    fn next_hop_words(&self) -> usize {
        match (self.flags.has(Flags::V6), self.flags.has(Flags::LINK_LOCAL)) {
            (false, false) => 1,
            (false, true) => 0,
            (true, false) => 4,
            (true, true) => 8,
        }
    }

    /// That of the `LOCAL_PREF`, if there is one.
    fn words_before_next_hop(&self) -> usize {
        usize::from(self.flags.has(Flags::LOCAL_PREF))
    }

    /// The next hop, in words.
    fn next_hop_in_words(&self) -> &[u32] {
        // invariant: the words are as many as the flags say.
        &self.words[self.words_before_next_hop()..][..self.next_hop_words()]
    }

    fn words_before_path(&self) -> usize {
        self.words_before_next_hop()
            + self.next_hop_words()
            + usize::from(self.flags.has(Flags::OTC))
            + 2 * usize::from(self.flags.has(Flags::AGGREGATOR))
    }

    /// The `n` words `before` words after the path begins.
    fn list(&self, before: usize, n: usize) -> &[u32] {
        let from = self.words_before_path() + before;
        // invariant: the words are as many as the counts say.
        &self.words[from..from + n]
    }

    /// `NEXT_HOP`, or the `MP_REACH_NLRI` next hop.
    #[must_use]
    pub fn next_hop(&self) -> NextHop {
        match self.next_hop_in_words() {
            [] => NextHop::None,
            [v4] => NextHop::Ipv4(Ipv4Addr::from_bits(*v4)),
            v6 => {
                let (global, link_local) = v6.split_at(4);
                NextHop::Ipv6 {
                    global: v6_of(global),
                    link_local: (!link_local.is_empty()).then(|| v6_of(link_local)),
                }
            }
        }
    }

    /// The next hop to resolve, as [`PathAttrs::next_hop_addr`] has it.
    #[must_use]
    pub fn next_hop_addr(&self) -> IpAddr {
        match self.forward() {
            Forward::Discard => return drops(&self.next_hop()),
            Forward::Kernel | Forward::Nowhere | Forward::Hops => return KERNELS,
            Forward::NextHop | Forward::Given | Forward::Loose | Forward::Overlay => {}
        }
        match self.next_hop_in_words() {
            [] => KERNELS,
            [v4] => Ipv4Addr::from_bits(*v4).into(),
            v6 => v6_of(&v6[..4]).into(),
        }
    }

    /// The next hop to resolve, with what the route's label or SID has packets put into.
    #[must_use]
    pub fn target(&self) -> Target {
        // Most routes have neither a label nor a SID, nor anything else apart.
        if !self.more.has(More::RARE) {
            return Target::from(self.next_hop_addr());
        }
        Target {
            addr: self.next_hop_addr(),
            encap: match self.forward() {
                Forward::NextHop | Forward::Loose => Encap::read(self.nlri_rest()),
                _ => Encap::None,
            },
            label: self.extra().and_then(|e| e.label.given()),
        }
    }

    /// `AS_PATH`.
    #[must_use]
    pub fn as_path(&self) -> PathRef<'_> {
        PathRef::from_words(self.list(0, self.path.into()))
    }

    /// What the path counts for in route selection:
    /// [`hop_count`](bgpfc_wire::as_path::AsPath::hop_count).
    #[must_use]
    pub fn hop_count(&self) -> u16 {
        self.hops
    }

    /// Whether export finds the same in `self`, a set received, as in `after`, which
    /// policy made of it ([`Undo::is_alike`]).
    #[cfg(test)]
    pub(crate) fn exports_as(&self, after: &AttrSet) -> bool {
        self.as_path() == after.as_path()
            && self.forward() == after.forward()
            && self.aigp().is_some() == after.aigp().is_some()
    }

    /// Something of all of it but the last words, to have it at hand, the count of
    /// its holders included.
    ///
    /// Time: O(1).
    pub(crate) fn glance(this: &Arc<AttrSet>) -> u32 {
        let words = this.words.get(12).or(this.words.last());
        let holders = u32::try_from(Arc::strong_count(this)).unwrap_or_default();
        holders ^ u32::from(this.path) ^ words.copied().unwrap_or_default()
    }

    /// The leftmost AS of the path outside our confederation (RFC 5065), if
    /// it has one.
    ///
    /// Time: O(1), and in a confederation O(its part of the path).
    pub(crate) fn first_as(&self) -> Option<Asn> {
        let first = self.as_path().outside_asns().next();
        first.filter(|a| *a != Asn(0))
    }

    fn community_words(&self) -> &[u32] {
        self.lists()[0]
    }

    /// Whether any of its communities is of those that RFC 1997 reserves for well-known ones,
    /// "0xFFFF0000 through 0xFFFFFFFF".
    ///
    /// Time: O(1).
    pub(crate) fn has_well_known(&self) -> bool {
        self.more.has(More::RESERVED)
    }

    /// COMMUNITIES, sorted.
    pub fn communities(&self) -> impl ExactSizeIterator<Item = Community> + '_ {
        self.community_words().iter().map(|c| Community(*c))
    }

    /// Whether the route carries `c`.
    #[must_use]
    ///
    /// Time: O(log c), c the communities.
    pub fn has_community(&self, c: Community) -> bool {
        // Those asked for of every route are well-known ones.
        (self.has_well_known() || !is_reserved(c.0))
            && self.community_words().binary_search(&c.0).is_ok()
    }

    /// Extended Communities, sorted.
    pub fn ext_communities(&self) -> impl ExactSizeIterator<Item = ExtendedCommunity> + '_ {
        self.lists()[1].as_chunks().0.iter().map(|[high, low]| {
            let bits = u64::from(*high) << 32 | u64::from(*low);
            ExtendedCommunity(bits.to_be_bytes())
        })
    }

    /// Large Communities, sorted and unique.
    pub fn large_communities(&self) -> impl ExactSizeIterator<Item = LargeCommunity> + '_ {
        let members = self.lists()[2].as_chunks().0.iter();
        members.map(|&[global, local1, local2]| LargeCommunity {
            global,
            local1,
            local2,
        })
    }

    /// AGGREGATOR.
    #[must_use]
    pub fn aggregator(&self) -> Option<Aggregator> {
        if !self.flags.has(Flags::AGGREGATOR) {
            return None;
        }
        // invariant: the flag says that they are there, before the path.
        let at = self.words_before_path() - 2;
        Some(Aggregator {
            asn: Asn(self.words[at]),
            address: Ipv4Addr::from_bits(self.words[at + 1]),
        })
    }

    /// Which of the known attributes have the Partial bit (RFC 4271 §5).
    ///
    /// Time: O(1).
    #[must_use]
    pub fn partial(&self) -> Partial {
        if !self.flags.has(Flags::PARTIAL) {
            return Partial::NONE;
        }
        // The word holds an octet.
        let med = usize::from(self.more.has(More::MED));
        let word = self.list(usize::from(self.path) + med, 1)[0];
        Partial::from_bits(u8::try_from(word).unwrap_or_default())
    }

    /// Which of the attributes that [`Partial`] tells of there are.
    ///
    /// Time: O(1).
    pub(crate) fn optional(&self) -> Partial {
        let lists = self.lists();
        Partial::those(|c| match c {
            code::AGGREGATOR => self.flags.has(Flags::AGGREGATOR),
            code::COMMUNITIES => !lists[0].is_empty(),
            code::EXTENDED_COMMUNITIES => !lists[1].is_empty(),
            code::LARGE_COMMUNITIES => !lists[2].is_empty(),
            _ => self.flags.has(Flags::OTC),
        })
    }

    /// The attributes that are only passed on, by type code.
    #[must_use]
    pub fn unknown(&self) -> &[UnknownAttribute] {
        self.rare().map_or(&[], |r| &r.unknown)
    }

    /// Only to Customer (RFC 9234 §5).
    #[must_use]
    pub fn otc(&self) -> Option<Asn> {
        // invariant: the flag says that it is there, after the next hop.
        let at = self.words_before_next_hop() + self.next_hop_words();
        (self.flags.has(Flags::OTC)).then(|| Asn(self.words[at]))
    }

    /// `ORIGINATOR_ID` and `CLUSTER_LIST` (RFC 4456 §8).
    #[must_use]
    pub fn reflection(&self) -> Option<&Reflection> {
        self.rare()?.reflection.as_deref()
    }

    /// The Accumulated IGP Metric (RFC 7311).
    #[must_use]
    pub fn aigp(&self) -> Option<&Aigp> {
        self.rare()?.aigp.as_deref()
    }

    /// What the NLRI says besides the destination, such as a label.
    #[must_use]
    pub fn nlri_rest(&self) -> &[u8] {
        self.rare().map_or(&[], |r| &r.nlri_rest)
    }

    /// The signed path that the route came with.
    #[must_use]
    pub fn signed(&self) -> Option<&Signed> {
        self.rare()?.signed.as_deref()
    }

    /// What policy keeps with the route besides its attributes.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn extra(&self) -> Option<&Extra> {
        self.rare()?.extra.as_deref()
    }

    /// Octets it takes, with those apart but for the communities, which others may have too, for
    /// memory accounting.
    #[must_use]
    pub fn heap_size(&self) -> usize {
        size_of_val(self)
            + self.rare().map_or(0, |r| {
                // Beside the counts of its holders.
                (16 + size_of::<Apart>() + size_of::<Rare>())
                    + (r.unknown.iter())
                        .map(|u| size_of::<UnknownAttribute>() + u.value.len())
                        .sum::<usize>()
                    + (r.signed.as_ref()).map_or(0, |s| s.path.encoded_len())
                    + (r.extra.as_ref()).map_or(0, |e| {
                        let own = e.own.iter().map(|o| size_of_val(o) + o.1.len());
                        let hops = e.hops.as_ref().map_or(0, |h| size_of_val(&**h));
                        size_of::<Extra>() + own.sum::<usize>() + hops
                    })
            })
    }
}

impl std::fmt::Debug for AttrSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.unpack().fmt(f)
    }
}

// The interner hashes the attributes of every UPDATE. A derived Hash makes a
// hasher call per field and per element, and SipHash costs about as much per
// call as per eight octets hashed; this one writes the same as a few long runs
// of octets. The lists come with their lengths, so different attributes rarely
// meet; equal ones always hash alike, which is all `Eq` needs.
impl Hash for AttrSet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.feed(&self.words, self.lists(), self.rare(), state);
    }
}

/// Whether two sets have the same rare attributes, whatever their communities.
fn alike(a: Option<&Rare>, b: Option<&Rare>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            (&a.unknown, &a.reflection, &a.aigp) == (&b.unknown, &b.reflection, &b.aigp)
                && (&a.nlri_rest, &a.signed, &a.extra) == (&b.nlri_rest, &b.signed, &b.extra)
        }
        _ => false,
    }
}

impl Rare {
    /// These without the communities.
    fn own(&self) -> Rare {
        Rare {
            lists: None,
            unknown: self.unknown.clone(),
            reflection: self.reflection.clone(),
            aigp: self.aigp.clone(),
            nlri_rest: self.nlri_rest.clone(),
            signed: self.signed.clone(),
            extra: self.extra.clone(),
        }
    }

    fn write<H: Hasher>(&self, w: &mut Chunks<'_, H>) {
        if let Some(r) = &self.reflection {
            w.put(&r.originator.map_or(0, RouterId::to_u32).to_ne_bytes());
            w.len(r.clusters.len());
            for c in &r.clusters {
                w.put(&c.0.to_ne_bytes());
            }
        }
        if let Some(a) = &self.aigp {
            w.len(a.as_bytes().len());
            w.put(a.as_bytes());
        }
        if let Some(s) = &self.signed {
            // The signatures alone tell one from another.
            let blocks = s.path.blocks.iter().flat_map(|b| &b.signatures);
            for signature in blocks {
                w.put(&signature.octets);
            }
            w.put(&[s.verdict as u8]);
        }
        if let Some(e) = &self.extra {
            for n in [e.preference, e.source.map(u32::from), e.label.label] {
                w.put(&n.unwrap_or(0).to_ne_bytes());
            }
            for h in e.hops.iter().flat_map(|h| h.iter()) {
                w.put(format!("{h:?}").as_bytes());
            }
            for (number, value) in &e.own {
                w.put(&number.to_ne_bytes());
                w.len(value.len());
                w.put(value);
            }
        }
        w.len(self.nlri_rest.len());
        w.put(&self.nlri_rest);
        for u in &self.unknown {
            w.put(&[u.flags, u.code]);
            w.len(u.value.len());
            w.put(&u.value);
        }
    }
}
