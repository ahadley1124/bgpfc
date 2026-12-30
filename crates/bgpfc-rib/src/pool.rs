//! The sets of attributes, each once, and their numbers.
//!
//! A route is what the RIB has most of: a million for each neighbor with a full
//! table. So the tables hold it as a [`Packed`], eight octets with nothing
//! outside, and what it shares with others, its attributes, stays here under a
//! number of 28 bits. A number stands for two sets: the one import policy made
//! and the one the peer sent. Routes that came with the same attributes and that
//! policy treated alike have one number, and what the peer sent costs a route
//! nothing, whether policy leaves its routes alone or changes each of them. Where it
//! changes them, the set the peer sent is there as what it takes to make it of the
//! other ([`Undo`]), which is the same for most sets that one policy changes and is
//! there once for all of them.
//!
//! A [`Route`] is the same in full, to work with. [`AttrPool::pack`] turns one
//! into the other, and [`AttrPool::open`] shows what is packed.
//!
//! After the routes, the sets are what a table takes most memory for: it has one
//! for every five or six routes. Here each costs 32 octets and about 10 to find it by.
//! The communities of several sets are there once ([`ListPool`]).

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use bgpfc_rpki::RouteOrigin;
use bgpfc_sys::fetch;
use bgpfc_wire::types::Asn;

use crate::Held;
use crate::attr_set::{AttrSet, LaidOut, Layout, Undo};
use crate::attrs::PathAttrs;
use crate::lists::ListPool;
use crate::memory::{MemoryUse, Use, block, room, sum};
use crate::nexthop::Target;
use crate::numbers::Numbers;
use crate::store::{Hint, PeerId, Route, Verdicts};

/// No entry of a pool.
const NONE: u32 = u32::MAX;

/// How many entries of one set after policy are looked at for the set received.
/// More than that share nothing, which costs memory but no time.
const NEAR: usize = 8;

/// For how many entries [`AttrPool::open_again`] remembers what their routes came with.
const UNDONE: usize = 1024;

/// The [`Place`] of a set that is for several pools, each of which has a number of its own
/// for it.
const COMMON: u32 = u32::MAX - 1;

/// The number of a set in the pool of the RIB that interned it, where that is
/// all that policy made of it. Not one of the attributes: sets that differ in it
/// alone are equal.
pub(crate) struct Place(AtomicU32);

impl Default for Place {
    fn default() -> Self {
        Place(AtomicU32::new(NONE))
    }
}

/// The sets that the parts of a table over several cores make of the same routes, of which each
/// has some: the first to make one leaves it here for the others, so that it is there once and
/// not once for each. They make the same, but where a policy looks at the destinations; then
/// each has its own. It is there while they work, and then the sets are theirs alone.
#[derive(Debug)]
pub struct Common(Left);

/// What one part has left for the others.
#[derive(Debug)]
enum Left {
    /// Of one UPDATE: what the neighbor sent, and what import policy made of it. There is no
    /// lock: a set never changes, and each of these is put here once.
    Update([OnceLock<Arc<AttrSet>>; 2]),
    /// Of the whole table, by the hash of each, in several maps with a lock for each: two
    /// parts seldom want the same.
    Table(RandomState, Box<[Mutex<ByHash>]>),
}

type ByHash = HashMap<u64, Arc<AttrSet>>;

impl Default for Common {
    /// For one UPDATE.
    fn default() -> Common {
        Common(Left::Update(Default::default()))
    }
}

impl Common {
    /// For all routes, which import policy judges anew.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn table() -> Common {
        let maps = (0..MAPS).map(|_| Mutex::default()).collect();
        Common(Left::Table(RandomState::new(), maps))
    }

    /// What another has left of an UPDATE that is equal to `attrs`.
    ///
    /// Time: O(a), a the size of the attributes.
    fn left(&self, attrs: &LaidOut<'_>) -> Option<Arc<AttrSet>> {
        let Left::Update(sets) = &self.0 else {
            return None;
        };
        let there = sets.iter().filter_map(OnceLock::get);
        there.into_iter().find(|set| attrs.is(set)).cloned()
    }

    /// `attrs`, or what another has left that is equal.
    ///
    /// Time: O(a), a the size of the attributes.
    fn one(&self, attrs: Arc<AttrSet>) -> Arc<AttrSet> {
        // Before any other thread can see it.
        attrs.place().0.store(COMMON, Relaxed);
        match &self.0 {
            Left::Update(sets) => {
                for one in sets {
                    let there = one.get_or_init(|| Arc::clone(&attrs));
                    if *there == attrs {
                        return Arc::clone(there);
                    }
                }
                attrs
            }
            Left::Table(hasher, maps) => {
                let hash = hasher.hash_one(&*attrs);
                // invariant: less than there are.
                let at = usize::try_from(hash % MAPS).unwrap_or(0);
                let mut map = maps[at].lock().unwrap_or_else(PoisonError::into_inner);
                let there = map.entry(hash).or_insert_with(|| Arc::clone(&attrs));
                // Others may have the same hash.
                if *there == attrs {
                    return Arc::clone(there);
                }
                attrs
            }
        }
    }
}

/// How many maps [`Left::Table`] has.
const MAPS: u64 = 256;

/// What a number stands for.
#[derive(Debug)]
struct Entry {
    /// After import policy; `None` while the entry is free.
    attrs: Option<Arc<AttrSet>>,
    state: State,
}

const _: () = assert!(size_of::<Entry>() == 24);

/// What there is of an entry beside its set, in 8 octets, from the lowest:
///
/// - 16 bits: which of the next hops in use theirs is ([`crate::nexthop::NextHops`]), if that
///   was known when a route last got the number, and is one of the first 65535. All ones is
///   none: then the set has it.
/// - 20 bits: how many routes have the entry, and how many [`SetNumber`]s there are of it.
///   More than fit get another one ([`FULL`]).
/// - 28 bits: what makes the set the peer sent of it, by its place in [`Undos`]; all ones where
///   policy left it alone. Of a free entry, the next free one.
#[derive(Clone, Copy, Debug)]
struct State(u64);

/// How many routes one entry is for.
const FULL: u32 = (1 << 20) - 1;

impl State {
    const USES: u32 = 16;
    const LINK: u32 = 36;
    const NO_HOP: u16 = u16::MAX;
    /// Past any entry ([`Packed::new`]), and so past any [`Undo`], of which there are no more.
    const NO_LINK: u32 = (1 << 28) - 1;

    /// `link` is the place of an [`Undo`], or of a free entry, or `NONE`.
    fn new(link: u32, uses: u32, hop: Option<u32>) -> State {
        let link = if link == NONE { State::NO_LINK } else { link };
        assert!(link <= State::NO_LINK, "invariant: fewer than 2^28 entries");
        let hop = hop.and_then(|h| u16::try_from(h).ok());
        let hop = hop.unwrap_or(State::NO_HOP);
        State(u64::from(link) << State::LINK | u64::from(uses) << State::USES | u64::from(hop))
    }

    /// What `new` had.
    fn link(self) -> u32 {
        // invariant: 28 bits.
        let link = u32::try_from(self.0 >> State::LINK).unwrap_or(State::NO_LINK);
        if link == State::NO_LINK { NONE } else { link }
    }

    fn uses(self) -> u32 {
        // invariant: 20 bits.
        u32::try_from(self.0 >> State::USES & u64::from(FULL)).unwrap_or_default()
    }

    fn hop(self) -> Option<u32> {
        // invariant: 16 bits.
        let hop = u16::try_from(self.0 & u64::from(u16::MAX)).unwrap_or(State::NO_HOP);
        (hop != State::NO_HOP).then(|| hop.into())
    }

    /// As it is, but for how many routes have it.
    fn with_uses(self, uses: u32) -> State {
        debug_assert!(uses <= FULL);
        State(self.0 & !(u64::from(FULL) << State::USES) | u64::from(uses) << State::USES)
    }
}

/// What policies did to the sets, each once.
#[derive(Debug, Default)]
struct Undos {
    /// Each with how many entries have it; `None` for a free place.
    all: Vec<(Option<Arc<Undo>>, u32)>,
    free: Vec<u32>,
    places: HashMap<Arc<Undo>, u32>,
}

impl Undos {
    /// The one at `n`, unless that is `NONE`.
    fn get(&self, n: u32) -> Option<&Undo> {
        self.all.get(index(n))?.0.as_deref()
    }

    /// The place of `undo`, which one more entry has.
    fn add(&mut self, undo: Undo) -> u32 {
        if let Some(n) = self.places.get(&undo) {
            // invariant: the place of one that is there.
            self.all[index(*n)].1 += 1;
            return *n;
        }
        let undo = Arc::new(undo);
        let slot = (Some(Arc::clone(&undo)), 1);
        let n = if let Some(n) = self.free.pop() {
            self.all[index(n)] = slot;
            n
        } else {
            self.all.push(slot);
            // invariant: no more than there are entries.
            u32::try_from(self.all.len() - 1).unwrap()
        };
        self.places.insert(undo, n);
        n
    }

    /// An entry no longer has the one at `n`, if that is not `NONE`.
    fn give_back(&mut self, n: u32) {
        let Some(slot) = self.all.get_mut(index(n)) else {
            return;
        };
        slot.1 -= 1;
        if slot.1 == 0 {
            if let Some(undo) = slot.0.take() {
                self.places.remove(&undo);
            }
            self.free.push(n);
        }
        if self.places.is_empty() {
            *self = Undos::default();
        }
    }
}

/// What [`AttrPool::intern`] takes.
#[derive(Debug)]
pub enum Candidate {
    /// A set, which is the one instance from now on if there was none.
    Set(Arc<AttrSet>),
    /// Attributes that a set is made of only if there is none yet.
    Attrs(PathAttrs),
}

impl From<Arc<AttrSet>> for Candidate {
    fn from(attrs: Arc<AttrSet>) -> Candidate {
        Candidate::Set(attrs)
    }
}

impl From<PathAttrs> for Candidate {
    fn from(attrs: PathAttrs) -> Candidate {
        Candidate::Attrs(attrs)
    }
}

/// The sets of attributes, each once however many routes have it, and the numbers
/// that routes in the tables have for them.
#[derive(Debug)]
pub struct AttrPool<S = RandomState> {
    entries: Vec<Entry>,
    /// Of an entry the next one with the same set, all of which begin with the one in the
    /// index: only of those that have a next one, which few do.
    twins: Numbers,
    undos: Undos,
    /// The communities of the sets.
    lists: ListPool,
    /// Where attributes are laid out to look for their set.
    layout: Layout,
    /// While routes are judged again, for some entries the set that their routes came with
    /// ([`AttrPool::open_again`]); nothing otherwise.
    undone: Vec<Option<(u32, Arc<AttrSet>)>>,
    /// The first free entry.
    free: u32,
    /// How many entries are not.
    used: usize,
    /// The numbers of the sets by what they hash to. The hash is keyed
    /// (`RandomState`), so a peer cannot choose sets that collide.
    index: Numbers,
    hasher: S,
    /// Sets after the last sweep; one runs when they have doubled.
    swept_at: usize,
    /// Where the other parts of the table find what this one makes, and it what they do, while
    /// it takes an UPDATE.
    common: Option<Arc<Common>>,
    /// The number asked for last of a set that is for several pools: the routes of an UPDATE
    /// come one after another.
    last: AtomicU32,
}

impl Default for AttrPool {
    fn default() -> Self {
        AttrPool::with_hasher(RandomState::new())
    }
}

/// A route as the tables hold it: the number of its attributes, its peer, and in
/// 16 bits what validation says of it, why it is held if it is, whether it is
/// stale, whether its neighboring AS is its peer's own, and the glimpse of its attributes ([`Hint`]) that the number leaves room
/// for.
///
/// It holds its number for itself, so it is not to be copied, and is given back
/// with [`AttrPool::unpack`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Packed {
    /// The number, and below it the upper half of the next hop's tag.
    set: u32,
    peer: PeerId,
    /// From the lowest: the verdicts (7), why it is held (4), stale (1), a MED
    /// (1), its peer's own AS (1), and the lower part of the tag (2).
    bits: u16,
}

const _: () = assert!(size_of::<Packed>() == 8);

/// The number of a set that something beside the tables has: what a peer has of a destination
/// that pacing holds back ([`crate::pacing`]).
///
/// It is counted like a route, so it is not to be copied, and is given back with
/// [`AttrPool::let_go`]: until then its set stays. What the peer that a route came from sent,
/// and which next hop in use is its, are nothing to it.
#[must_use = "its set stays until it is given back"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SetNumber(u32);

const _: () = assert!(size_of::<SetNumber>() == 4);

impl SetNumber {
    /// How many values no entry has, for who keeps something else in a number's place.
    const SPARE: u32 = 3;

    fn new(n: u32) -> SetNumber {
        // invariant: an entry takes 24 octets, so that as many as would need one of the
        // three spare numbers take a hundred gigabytes, more than a router holds.
        assert!(
            n <= u32::MAX - Self::SPARE,
            "invariant: fewer entries than that"
        );
        SetNumber(n)
    }

    /// The `k`th of those values: it is of no pool, and is not to be given back to one.
    ///
    /// Time: O(1).
    pub(crate) const fn spare(k: u32) -> SetNumber {
        assert!(k < Self::SPARE);
        SetNumber(u32::MAX - k)
    }

    /// The number, which is held no longer.
    fn into_number(self) -> usize {
        index(self.0)
    }
}

#[cfg(test)]
impl SetNumber {
    /// One of no pool.
    ///
    /// Time: O(1).
    pub(crate) fn of(n: u32) -> SetNumber {
        SetNumber(n)
    }
}

/// What a [`Packed`] is, to compare it with others: it holds no number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark(u32, PeerId, u16);

impl Packed {
    /// What tells it apart from the other routes of its destination, and from itself with
    /// other attributes or in another state. Two paths of one peer with the same attributes
    /// (RFC 7911) have the same: neither is anything that the other is not.
    ///
    /// Time: O(1).
    pub(crate) fn mark(&self) -> Mark {
        Mark(self.set, self.peer, self.bits)
    }

    /// What is in a slot for a route that has none: it has no number to give back.
    pub(crate) const NOTHING: Packed = Packed {
        set: 0,
        peer: PeerId(u16::MAX),
        bits: 0,
    };

    /// What is where a slice of a [`Slab`](crate::slab::Slab) begins that no destination has, and
    /// the next one at `next`.
    ///
    /// Time: O(1).
    pub(crate) fn hole(next: u16) -> Packed {
        Packed {
            peer: PeerId(next),
            ..Packed::NOTHING
        }
    }

    /// The `next` of a [`Packed::hole`].
    ///
    /// Time: O(1).
    pub(crate) fn next_hole(&self) -> u16 {
        self.peer.0
    }

    const HELD: u32 = 7;
    const STALE: u16 = 1 << 11;
    const MED: u16 = 1 << 12;
    const OWN_AS: u16 = 1 << 13;
    const TAG: u32 = 14;

    fn new(set: u32, (route, own_as): (&Route, bool), hint: Hint) -> Packed {
        // invariant: 268 million sets of attributes, each with a hundred octets of
        // its own, are more than a machine that runs a router holds.
        assert!(set < 1 << 28, "invariant: fewer than 2^28 attribute sets");
        let tag = hint.next_hop();
        let mut packed = Packed {
            set: set << 4 | u32::from(tag >> 2),
            peer: route.peer,
            bits: route.verdicts.bits() | u16::from(tag & 3) << Packed::TAG,
        };
        if own_as {
            packed.bits |= Packed::OWN_AS;
        }
        if hint.has_med() {
            packed.bits |= Packed::MED;
        }
        packed.set_held(route.held);
        packed.set_stale(route.stale);
        packed
    }

    /// Time: O(1).
    pub(crate) fn peer(&self) -> PeerId {
        self.peer
    }

    /// Time: O(1).
    pub(crate) fn verdicts(&self) -> Verdicts {
        Verdicts::of_bits(self.bits & ((1 << Packed::HELD) - 1))
    }

    /// Time: O(1).
    pub(crate) fn set_verdicts(&mut self, verdicts: Verdicts) {
        let mask = (1 << Packed::HELD) - 1;
        self.bits = self.bits & !mask | verdicts.bits() & mask;
    }

    /// Why it is no candidate, if it is none.
    ///
    /// Time: O(1).
    pub(crate) fn held(&self) -> Option<Held> {
        let n = usize::from(self.bits >> Packed::HELD & 0xf);
        Held::ALL.get(n.checked_sub(1)?).copied()
    }

    /// Time: O(1).
    pub(crate) fn is_held(&self) -> bool {
        self.bits >> Packed::HELD & 0xf != 0
    }

    /// Time: O(1).
    pub(crate) fn set_held(&mut self, held: Option<Held>) {
        // As in `ALL`, which has fewer than 15.
        let n = held.map_or(0, |h| h as u16 + 1);
        self.bits = self.bits & !(0xf << Packed::HELD) | n << Packed::HELD;
    }

    /// Time: O(1).
    pub(crate) fn is_stale(&self) -> bool {
        self.bits & Packed::STALE != 0
    }

    /// Time: O(1).
    pub(crate) fn set_stale(&mut self, stale: bool) {
        self.bits = self.bits & !Packed::STALE | if stale { Packed::STALE } else { 0 };
    }

    /// Whether it has a MED that another route's can be lower than.
    ///
    /// Time: O(1).
    pub(crate) fn has_med(&self) -> bool {
        self.bits & Packed::MED != 0
    }

    /// Whether the neighboring AS it came through, which its MED is compared
    /// within, is known to be the AS of its peer.
    ///
    /// Time: O(1).
    pub(crate) fn has_own_as(&self) -> bool {
        self.bits & Packed::OWN_AS != 0
    }

    /// What it has of its next hop.
    fn tag(&self) -> u8 {
        // invariant: four bits, and two.
        let high = u8::try_from(self.set & 0xf).unwrap_or_default();
        let low = u8::try_from(self.bits >> Packed::TAG).unwrap_or_default();
        high << 2 | low
    }

    /// Whether its next hop may be that of `hint`.
    fn may_use(&self, hint: Hint) -> bool {
        hint.next_hop() == self.tag()
    }

    /// Its number, as an index.
    ///
    /// Time: O(1).
    pub(crate) fn at(&self) -> usize {
        // invariant: an index of a Vec.
        usize::try_from(self.set >> 4).unwrap_or(usize::MAX)
    }

    /// Its number, which it holds no longer.
    fn into_number(self) -> usize {
        self.at()
    }
}

/// The index `n` stands for.
fn index(n: u32) -> usize {
    // invariant: an index of a Vec, or `NONE`, which is past the end of any.
    usize::try_from(n).unwrap_or(usize::MAX)
}

impl<S: BuildHasher> AttrPool<S> {
    /// An empty pool hashing with `hasher`.
    ///
    /// Time: O(1).
    pub fn with_hasher(hasher: S) -> AttrPool<S> {
        AttrPool {
            entries: Vec::new(),
            twins: Numbers::default(),
            undos: Undos::default(),
            lists: ListPool::default(),
            layout: Layout::default(),
            undone: Vec::new(),
            free: NONE,
            used: 0,
            index: Numbers::default(),
            hasher,
            swept_at: 0,
            common: None,
            last: AtomicU32::new(NONE),
        }
    }

    /// The shared instance of `attrs`.
    ///
    /// Time: O(a), a the size of the attributes.
    pub fn intern(&mut self, attrs: impl Into<Candidate>) -> Arc<AttrSet> {
        match attrs.into() {
            Candidate::Set(attrs) => {
                if self.place(&attrs).is_some() {
                    return attrs;
                }
                let hash = self.hash(&attrs);
                if let Some(there) = self.there(hash, |a| *a == *attrs) {
                    return Arc::clone(there);
                }
                self.take_in(attrs, hash)
            }
            Candidate::Attrs(attrs) => {
                let head = self.layout.lay_out(attrs);
                let laid_out = self.layout.with(&head);
                let hash = self.hash(&laid_out);
                if let Some(there) = self.there(hash, |a| laid_out.is(a)) {
                    return Arc::clone(there);
                }
                let left = self.common.as_ref().and_then(|c| c.left(&laid_out));
                let attrs = left.unwrap_or_else(|| self.layout.set(head));
                self.take_in(attrs, hash)
            }
        }
    }

    /// The set there is with this hash that `is` it.
    fn there(&self, hash: u32, is: impl Fn(&AttrSet) -> bool) -> Option<&Arc<AttrSet>> {
        // invariant: the index has the numbers of entries in use.
        let of = |n| self.entries[index(n)].attrs.as_ref();
        of(self.index.find_by(hash, |n| of(n).is_some_and(|a| is(a)))?)
    }

    /// Put in a set of which there is none that is equal, with its hash. What it is then.
    fn take_in(&mut self, attrs: Arc<AttrSet>, hash: u32) -> Arc<AttrSet> {
        if self.index.len() >= 2 * self.swept_at.max(1024) {
            self.sweep();
        }
        let mut attrs = attrs;
        // Before others have it.
        self.lists.share(&mut attrs);
        let attrs = match &self.common {
            // One that is in a pool stays as it is.
            Some(common) if attrs.place().0.load(Relaxed) == NONE => common.one(attrs),
            _ => attrs,
        };
        self.add(&attrs, hash);
        attrs
    }

    /// [`AttrPool::intern`] for what is only looked at, and is not to be left for the other
    /// parts of the table: with all of a table between the sets that stay, their memory would
    /// be holes.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn intern_apart(&mut self, attrs: Arc<AttrSet>) -> Arc<AttrSet> {
        let common = self.common.take();
        let attrs = self.intern(attrs);
        self.common = common;
        attrs
    }

    /// What comes next is of an UPDATE that other parts of the table have as well, or of none.
    ///
    /// Time: O(1).
    pub(crate) fn set_common(&mut self, common: Option<Arc<Common>>) {
        self.common = common;
    }

    /// The low half of the hash.
    fn hash(&self, attrs: &impl Hash) -> u32 {
        let hash = self.hasher.hash_one(attrs) & u64::from(u32::MAX);
        // invariant: 32 bits.
        u32::try_from(hash).unwrap_or_default()
    }

    /// The number of `attrs`, if they are this pool's.
    fn place(&self, attrs: &Arc<AttrSet>) -> Option<u32> {
        let ours = |n: u32| {
            let there = self.entries.get(index(n)).and_then(|e| e.attrs.as_ref());
            there.is_some_and(|a| Arc::ptr_eq(a, attrs))
        };
        match attrs.place().0.load(Relaxed) {
            // In no pool yet.
            NONE => None,
            n if ours(n) => Some(n),
            // Another pool has it too.
            _ => {
                let last = Some(self.last.load(Relaxed)).filter(|n| ours(*n));
                last.or_else(|| {
                    let n = self.index.find_by(self.hash(attrs), ours)?;
                    self.last.store(n, Relaxed);
                    Some(n)
                })
            }
        }
    }

    /// Put in `attrs`, which are not there.
    fn add(&mut self, attrs: &Arc<AttrSet>, hash: u32) -> u32 {
        let n = self.put(Entry {
            attrs: Some(Arc::clone(attrs)),
            state: State::new(NONE, 0, None),
        });
        self.index.insert_new(hash, n);
        self.lists.note_change();
        if attrs.place().0.load(Relaxed) == COMMON {
            self.last.store(n, Relaxed);
        } else {
            attrs.place().0.store(n, Relaxed);
        }
        n
    }

    fn put(&mut self, entry: Entry) -> u32 {
        self.used += 1;
        if self.free == NONE {
            self.entries.push(entry);
            // invariant: `Packed::new` has fewer.
            return u32::try_from(self.entries.len() - 1).unwrap();
        }
        let n = self.free;
        // invariant: the free ones are a chain of entries.
        let e = &mut self.entries[index(n)];
        self.free = e.state.link();
        *e = entry;
        self.forget_undone(n);
        n
    }

    /// The next entry with the set of the one at `n`, or `NONE`.
    fn next(&self, n: u32) -> u32 {
        self.twins.get(n).unwrap_or(NONE)
    }

    /// Have the one at `next` follow it, or none if that is `NONE`.
    fn set_next(&mut self, n: u32, next: u32) {
        self.twins.remove_by(n, |_| true);
        if next != NONE {
            self.twins.insert_new(n, next);
        }
    }

    /// Whether no route has the entry at `n`, nor, where the count of the holders does not say
    /// so, another entry with the same set.
    fn is_idle(&self, n: u32, common: bool) -> bool {
        self.entries[index(n)].state.uses() == 0 && (!common || self.next(n) == NONE)
    }

    /// The number of `attrs`, which another holds for us.
    fn number(&mut self, attrs: &Arc<AttrSet>) -> u32 {
        self.place(attrs)
            .unwrap_or_else(|| self.add(attrs, self.hash(attrs)))
    }

    /// `route` as the tables hold it, whose next hop is the one at `hop`, if that is
    /// known, and whose neighboring AS is its peer's, if `own_as` says so.
    ///
    /// Time: O(1).
    pub(crate) fn pack(&mut self, route: &Route, hop: Option<u32>, own_as: bool) -> Packed {
        let hint = Hint::of(&route.attrs);
        let of = (route, own_as);
        let first = self.number(&route.attrs);
        let (mut at, mut seen) = (first, 0);
        while at != NONE && seen < NEAR {
            // invariant: a chain leads through entries.
            let e = &self.entries[index(at)];
            if e.state.uses() < FULL && self.came_as(e, route.received.as_ref()) {
                let state = State::new(e.state.link(), e.state.uses() + 1, hop);
                self.entries[index(at)].state = state;
                return Packed::new(at, of, hint);
            }
            (at, seen) = (self.next(at), seen + 1);
        }
        let received =
            (route.received.as_ref()).map_or(NONE, |r| self.undos.add(Undo::new(r, &route.attrs)));
        let e = &mut self.entries[index(first)];
        if e.state.uses() == 0 {
            // No route has it, whatever it stood for.
            let before = std::mem::replace(&mut e.state, State::new(received, 1, hop));
            self.undos.give_back(before.link());
            self.forget_undone(first);
            return Packed::new(first, of, hint);
        }
        let n = self.add_twin(first, State::new(received, 1, hop), seen < NEAR);
        Packed::new(n, of, hint)
    }

    /// One entry more for the set of the one at `first`, which is that in the index, to be
    /// found from there if it `is_near`.
    fn add_twin(&mut self, first: u32, state: State, is_near: bool) -> u32 {
        // invariant: it is in use.
        let attrs = self.entries[index(first)].attrs.clone();
        let n = self.put(Entry { attrs, state });
        if is_near {
            self.set_next(n, self.next(first));
            self.set_next(first, n);
        }
        n
    }

    /// The number of `attrs` to have in place of them, to be given back with
    /// [`AttrPool::let_go`].
    ///
    /// Time: O(1).
    pub(crate) fn hold(&mut self, attrs: &Arc<AttrSet>) -> SetNumber {
        let first = self.number(attrs);
        let (mut at, mut seen) = (first, 0);
        while at != NONE && seen < NEAR {
            // invariant: a chain leads through entries.
            let state = &mut self.entries[index(at)].state;
            if state.uses() < FULL {
                // Whatever the routes with it came with, and go through.
                *state = state.with_uses(state.uses() + 1);
                return SetNumber::new(at);
            }
            (at, seen) = (self.next(at), seen + 1);
        }
        SetNumber::new(self.add_twin(first, State::new(NONE, 1, None), seen < NEAR))
    }

    /// The set that `held` is the number of.
    ///
    /// Time: O(1).
    pub(crate) fn held(&self, held: &SetNumber) -> &Arc<AttrSet> {
        // invariant: an entry stays, with its set, while its number is held.
        self.entries[index(held.0)].attrs.as_ref().unwrap()
    }

    /// `held` given back: its set is for the caller to [`release`](Self::release).
    ///
    /// Time: O(1).
    pub(crate) fn let_go(&mut self, held: SetNumber) -> Arc<AttrSet> {
        let attrs = Arc::clone(self.held(&held));
        self.give_back(held.into_number());
        attrs
    }

    /// `held` given back, and its set released.
    ///
    /// Time: O(1).
    pub(crate) fn drop_held(&mut self, held: SetNumber) {
        let attrs = self.let_go(held);
        self.release(attrs);
    }

    /// One route or [`SetNumber`] fewer has the entry at `at`.
    fn give_back(&mut self, at: usize) {
        let state = &mut self.entries[at].state;
        *state = state.with_uses(state.uses() - 1);
        if state.uses() == 0 {
            self.unlink(at);
        }
    }

    /// Whether `e` stands for a route that came with `received`, `None` being its own
    /// attributes.
    fn came_as(&self, e: &Entry, received: Option<&Arc<AttrSet>>) -> bool {
        match (self.undos.get(e.state.link()), received) {
            (None, None) => true,
            // invariant: an entry in use has them.
            (Some(undo), Some(r)) => undo.makes(r, e.attrs.as_ref().unwrap()),
            _ => false,
        }
    }

    /// The route given back, as [`used`](Self::used) has it: the set is for the
    /// caller to [`release`](Self::release).
    ///
    /// Time: O(1).
    pub(crate) fn unpack(&mut self, packed: Packed) -> Route {
        let route = self.used(&packed);
        self.give_back(packed.into_number());
        route
    }

    /// Take out an entry that no route has, unless it is the one in the index: that stays
    /// while its set does.
    fn unlink(&mut self, at: usize) {
        // invariant: as `Packed::new` has it.
        let own = u32::try_from(at).unwrap();
        let next = self.next(own);
        // invariant: the entry of a set stays while others have the set.
        let first = self.entries[at].attrs.as_ref().and_then(|a| self.place(a));
        if first == Some(own) {
            return;
        }
        // One that is not in the chain finds itself nowhere in it.
        let mut before = first.unwrap_or(NONE);
        for _ in 0..NEAR {
            match self.next(before) {
                NONE => break,
                n if n == own => {
                    self.set_next(before, next);
                    break;
                }
                n => before = n,
            }
        }
        self.set_next(own, NONE);
        self.free(at);
    }

    fn free(&mut self, at: usize) {
        // invariant: as `Packed::new` has it.
        let own = u32::try_from(at).unwrap();
        self.used -= 1;
        self.undos.give_back(self.entries[at].state.link());
        if self.used == 0 {
            // The last one: back to nothing.
            self.entries = Vec::new();
            self.twins = Numbers::default();
            self.lists = ListPool::default();
            self.free = NONE;
            return;
        }
        self.entries[at] = Entry {
            attrs: None,
            state: State::new(self.free, 0, None),
        };
        self.free = own;
    }

    /// Give back one holder's share of `attrs`, and drop the entry as well when
    /// that was the last one outside. Removing a route through here frees its set
    /// with the route, rather than at the next sweep, which remains for sets given
    /// up otherwise.
    ///
    /// Time: O(1).
    pub fn release(&mut self, attrs: Arc<AttrSet>) {
        // Two holders: the entry and `attrs`. No other thread can take a new one
        // from nothing, so the count cannot rise meanwhile. A route in a table
        // holds none, but is counted, and an entry with a set received holds one.
        // One that is for several pools has holders that are none of this one's: it goes when no
        // route here has it. Who has it still and gives it a route puts it in again.
        let common = attrs.place().0.load(Relaxed) == COMMON;
        if (common || Arc::strong_count(&attrs) == 2)
            && let Some(n) = self.place(&attrs)
            && self.is_idle(n, common)
        {
            self.drop_set(n);
        }
        drop(attrs);
    }

    fn drop_set(&mut self, n: u32) {
        // invariant: the entry of a set has it.
        let hash = self.hash(self.entries[index(n)].attrs.as_ref().unwrap());
        self.index.remove_by(hash, |m| m == n);
        self.lists.note_change();
        self.free(index(n));
    }

    /// Drop the sets that nobody has any more.
    ///
    /// Time: O(n).
    pub fn sweep(&mut self) {
        for at in 0..self.entries.len() {
            let Some(e) = self.entries.get(at) else {
                // The last one went.
                break;
            };
            let Some(attrs) = &e.attrs else { continue };
            let common = attrs.place().0.load(Relaxed) == COMMON;
            // Only the first with a set is given up here; the others go with their routes.
            let unheld = common || Arc::strong_count(attrs) == 1;
            // As `Packed::new` has it, they all fit.
            let Ok(n) = u32::try_from(at) else { break };
            if unheld && self.is_idle(n, common) {
                self.drop_set(n);
            }
        }
        self.swept_at = self.index.len();
    }

    /// How many sets there are.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether there is none.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The route in full.
    ///
    /// Time: O(1), and O(a), a the size of the attributes, where policy changed them.
    pub(crate) fn open(&self, packed: &Packed) -> Route {
        let (attrs, undo) = (self.attrs(packed), self.undo(packed));
        Route {
            attrs: Arc::clone(attrs),
            received: undo.map(|undo| undo.received(attrs)),
            peer: packed.peer,
            verdicts: packed.verdicts(),
            held: packed.held(),
            stale: packed.is_stale(),
        }
    }

    /// [`AttrPool::open`] for a route that is to be judged again, with the set that it came with
    /// as the one instance there is of it. The other routes with its number, a few destinations
    /// on mostly, need not have it made: it is remembered until [`AttrPool::end_again`].
    ///
    /// Time: as [`AttrPool::open`], and O(1) for one that is remembered.
    pub(crate) fn open_again(&mut self, packed: &Packed) -> Route {
        let mut route = Route {
            attrs: Arc::clone(self.attrs(packed)),
            received: None,
            peer: packed.peer,
            verdicts: packed.verdicts(),
            held: packed.held(),
            stale: packed.is_stale(),
        };
        let Some(undo) = self.undo(packed) else {
            return route;
        };
        // invariant: as `Packed::new` has it.
        let n = u32::try_from(packed.at()).unwrap();
        if let Some(Some((of, a))) = self.undone.get(packed.at() % UNDONE)
            && *of == n
        {
            route.received = Some(Arc::clone(a));
            return route;
        }
        let made = undo.received(&route.attrs);
        let made = self.intern_apart(made);
        route.received = Some(Arc::clone(&made));
        if self.undone.is_empty() {
            self.undone.resize_with(UNDONE, || None);
        }
        let last = self.undone[packed.at() % UNDONE].replace((n, made));
        if let Some((_, a)) = last {
            self.release(a);
        }
        route
    }

    /// The entry `n` stands for something else from now on. Whoever asks for this has a set that
    /// goes: the one remembered goes with the next sweep at the latest.
    fn forget_undone(&mut self, n: u32) {
        if let Some(slot) = self.undone.get_mut(index(n) % UNDONE)
            && slot.as_ref().is_some_and(|(of, _)| *of == n)
        {
            *slot = None;
        }
    }

    /// No more routes are judged again for now.
    ///
    /// Time: O(1), and O([`UNDONE`]) if some were.
    pub(crate) fn end_again(&mut self) {
        for (_, a) in std::mem::take(&mut self.undone).into_iter().flatten() {
            self.release(a);
        }
    }

    /// The route as export and the FIB see it: [`Route::received`] is the set after
    /// policy where that makes no difference to them.
    ///
    /// Time: O(1).
    pub(crate) fn used(&self, packed: &Packed) -> Route {
        if self.undo(packed).is_some_and(|undo| !undo.is_alike()) {
            return self.open(packed);
        }
        Route {
            attrs: Arc::clone(self.attrs(packed)),
            received: None,
            peer: packed.peer,
            verdicts: packed.verdicts(),
            held: packed.held(),
            stale: packed.is_stale(),
        }
    }

    fn entry(&self, packed: &Packed) -> &Entry {
        // invariant: an entry stays while a route has its number.
        &self.entries[packed.at()]
    }

    /// What makes its attributes as they were received, if policy changed them.
    fn undo(&self, packed: &Packed) -> Option<&Undo> {
        self.undos.get(self.entry(packed).state.link())
    }

    /// Fetch from main memory what leads to its attributes.
    ///
    /// Time: O(1).
    pub(crate) fn fetch(&self, packed: &Packed) {
        fetch(self.entry(packed));
    }

    /// Its attributes as import policy gave them.
    ///
    /// Time: O(1).
    pub(crate) fn attrs(&self, packed: &Packed) -> &Arc<AttrSet> {
        // invariant: an entry in use has them.
        self.entry(packed).attrs.as_ref().unwrap()
    }

    /// Its attributes as its peer sent them.
    ///
    /// Time: O(1), and O(a), a the size of the attributes, where policy changed them.
    pub(crate) fn received(&self, packed: &Packed) -> Arc<AttrSet> {
        let attrs = self.attrs(packed);
        let undo = self.undo(packed);
        undo.map_or_else(|| Arc::clone(attrs), |undo| undo.received(attrs))
    }

    /// Whether it came with `received`.
    ///
    /// Time: O(a), a the size of the attributes.
    pub(crate) fn came_with(&self, packed: &Packed, received: &Arc<AttrSet>) -> bool {
        let attrs = self.attrs(packed);
        match self.undo(packed) {
            None => Arc::ptr_eq(attrs, received) || attrs == received,
            Some(undo) => undo.makes(received, attrs),
        }
    }

    /// The origin of the path it came with, `us` being our AS (RFC 6811 §2): mostly
    /// that of the path after policy.
    ///
    /// Time: O(1), and O(a), a the size of the attributes, where policy changed the
    /// path.
    pub(crate) fn origin(&self, packed: &Packed, us: Asn) -> RouteOrigin {
        if self.undo(packed).is_none_or(Undo::is_alike) {
            RouteOrigin::from_as_path(&self.attrs(packed).as_path(), us)
        } else {
            RouteOrigin::from_as_path(&self.received(packed).as_path(), us)
        }
    }

    /// The same without the work, where policy changed the path.
    ///
    /// Time: O(p), p the ASes of the path.
    pub(crate) fn origin_at_hand(&self, packed: &Packed, us: Asn) -> Option<RouteOrigin> {
        (self.undo(packed).is_none_or(Undo::is_alike))
            .then(|| RouteOrigin::from_as_path(&self.attrs(packed).as_path(), us))
    }

    /// The next hop it is used with ([`Route::next_hop`]).
    ///
    /// Time: O(1).
    pub(crate) fn next_hop(&self, packed: &Packed) -> Target {
        self.attrs(packed).target()
    }

    /// Which of the next hops in use its is, if that is known, and whether others
    /// have its number too, so that its set stays without it: without a look at its attributes.
    ///
    /// Time: O(1).
    pub(crate) fn hop(&self, packed: &Packed) -> (Option<u32>, bool) {
        let state = self.entry(packed).state;
        (state.hop(), state.uses() > 1)
    }

    /// Give `packed` back where others have its number ([`AttrPool::hop`]): there
    /// is nothing to release.
    ///
    /// Time: O(1).
    pub(crate) fn drop_one(&mut self, packed: Packed) {
        let state = &mut self.entries[packed.into_number()].state;
        debug_assert!(state.uses() > 1);
        *state = state.with_uses(state.uses() - 1);
    }

    /// Whether `a` and `b` have one next hop: mostly without a look at the
    /// attributes of either.
    ///
    /// Time: O(1).
    pub(crate) fn same_hop(&self, a: &Packed, b: &Packed) -> bool {
        a.tag() == b.tag()
            && match (self.hop(a).0, self.hop(b).0) {
                (Some(a), Some(b)) => a == b,
                _ => self.next_hop(a) == self.next_hop(b),
            }
    }

    /// Something of what `packed` stands for, to have it at hand
    /// ([`crate::prefix_map::PrefixMap::retain_with`]).
    ///
    /// Time: O(1).
    pub(crate) fn glance(&self, packed: &Packed) -> u32 {
        self.entry(packed).state.uses()
    }

    /// Whether its next hop is `to`, whose hint is `hint`: mostly without a look
    /// at its attributes.
    ///
    /// Time: O(1).
    pub(crate) fn uses(&self, packed: &Packed, to: Target, hint: Hint) -> bool {
        packed.may_use(hint) && self.next_hop(packed) == to
    }

    /// Whether `packed` is `route`, in all but that it may be stale.
    ///
    /// Time: O(1).
    pub(crate) fn is(&self, packed: &Packed, route: &Route) -> bool {
        packed.peer == route.peer
            && packed.verdicts() == route.verdicts
            && packed.held() == route.held
            && Arc::ptr_eq(self.attrs(packed), &route.attrs)
            && self.came_as(self.entry(packed), route.received.as_ref())
    }

    /// The communities of the sets.
    ///
    /// Time: O(1).
    #[cfg(test)]
    pub(crate) fn lists(&self) -> &ListPool {
        &self.lists
    }

    /// Say in `all` what the sets are and take, about.
    ///
    /// Time: O(1).
    pub(crate) fn memory(&self, all: &mut MemoryUse) {
        let entries = &self.entries;
        all.attributes = Use {
            count: self.index.len(),
            octets: sum(entries.iter(), entries.len(), |e| {
                // Its share, if other entries or parts of the table have the set too.
                e.attrs.as_ref().map_or(0, |a| {
                    // With the counts of its holders; what is apart is in the lists.
                    let whole = block(size_of_val(&**a) + 2 * size_of::<usize>());
                    whole / Arc::strong_count(a)
                })
            }),
        };
        all.communities = self.lists.memory();
        all.numbers = Use {
            count: self.used,
            octets: room::<Entry>(entries.capacity()) + self.index.octets() + self.twins.octets(),
        };
        let undos = &self.undos.all;
        // Each is in the table of their places too.
        let slot = size_of::<(Option<Arc<Undo>>, u32)>() + size_of::<(Arc<Undo>, u32)>() + 1;
        all.changed = Use {
            count: self.undos.places.len(),
            octets: undos.len() * slot
                + sum(undos.iter(), undos.len(), |(undo, _)| {
                    let one = |u: &Arc<Undo>| block(size_of::<Undo>() + 16) + u.octets();
                    undo.as_ref().map_or(0, one)
                }),
        };
    }

    /// Heap octets, but for the sets themselves.
    ///
    /// Time: O(n).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.entries.capacity() * size_of::<Entry>()
            + self.undos.all.capacity() * size_of::<(Option<Arc<Undo>>, u32)>()
            + self.undos.places.len() * size_of::<Undo>()
            + self.index.heap_bytes()
            + self.twins.heap_bytes()
            + self.lists.heap_bytes()
    }

    /// Check that `routes`, all there are, are what the entries say.
    ///
    /// Time: O(n).
    #[cfg(test)]
    pub(crate) fn check<'a>(&self, routes: impl Iterator<Item = &'a Packed>) {
        self.check_with(routes, [].into_iter());
    }

    /// The same where there are `held` as well.
    ///
    /// Time: O(n).
    #[cfg(test)]
    pub(crate) fn check_with<'a>(
        &self,
        routes: impl Iterator<Item = &'a Packed>,
        held: impl Iterator<Item = &'a SetNumber>,
    ) {
        let mut have = std::collections::HashMap::<usize, u32>::new();
        for n in held {
            *have.entry(index(n.0)).or_default() += 1;
        }
        for r in routes {
            *have.entry(r.at()).or_default() += 1;
            assert_eq!(Hint::of(self.attrs(r)).has_med(), r.has_med());
            assert!(self.used(r).received().exports_as(&self.received(r)));
            assert!(self.uses(r, self.next_hop(r), Hint::of(self.attrs(r))));
        }
        let (mut used, mut sets) = (0, 0);
        let mut undone = std::collections::HashMap::<usize, u32>::new();
        for (at, e) in self.entries.iter().enumerate() {
            assert_eq!(have.get(&at).copied().unwrap_or(0), e.state.uses(), "{at}");
            let Some(attrs) = &e.attrs else {
                assert_eq!(e.state.uses(), 0, "{at}");
                assert_eq!(self.next(u32::try_from(at).unwrap()), NONE, "{at}");
                continue;
            };
            used += 1;
            let first = index(self.place(attrs).unwrap());
            if e.state.link() != NONE {
                *undone.entry(index(e.state.link())).or_default() += 1;
            }
            if first != at {
                assert!(e.state.uses() > 0, "{at}");
                continue;
            }
            sets += 1;
            let same = |n: u32| index(n) == at;
            assert!(self.index.find_by(self.hash(attrs), same).is_some(), "{at}");
        }
        assert_eq!((used, sets), (self.used, self.index.len()));
        assert_eq!(undone.len(), self.undos.places.len());
        for (n, uses) in undone {
            assert_eq!(self.undos.all[n].1, uses);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bgpfc_rpki::{AspaState, RovState};
    use bgpfc_wire::as_path::AsPath;
    use bgpfc_wire::attribute::Origin;
    use bgpfc_wire::community::{Community, LargeCommunity};
    use bgpfc_wire::mp::NextHop;

    use super::*;

    fn set(med: u32) -> Arc<AttrSet> {
        Arc::from(PathAttrs {
            signed: None,
            partial: bgpfc_wire::attribute::Partial::NONE,
            extra: None,
            nlri_rest: Box::default(),
            aigp: None,
            marks: crate::Marks::default(),
            origin: Origin::Igp,
            as_path: AsPath::empty(),
            next_hop: NextHop::Ipv4(Ipv4Addr::from(0x0a00_0000 + med)),
            med: Some(med),
            local_pref: None,
            atomic_aggregate: false,
            aggregator: None,
            communities: Box::default(),
            ext_communities: Box::default(),
            large_communities: Box::default(),
            unknown: Box::default(),
            otc: None,
            reflection: None,
        })
    }

    fn route(attrs: &Arc<AttrSet>, received: Option<&Arc<AttrSet>>) -> Route {
        Route {
            attrs: Arc::clone(attrs),
            received: received.map(Arc::clone),
            peer: PeerId(7),
            verdicts: Verdicts::new(RovState::Valid, AspaState::Disabled),
            held: None,
            stale: false,
        }
    }

    #[test]
    fn a_route_comes_out_as_it_went_in() {
        let mut pool = AttrPool::default();
        let sets = [set(0), set(1), set(77)];
        let mut all = Vec::new();
        for (i, attrs) in sets.iter().enumerate() {
            for held in Held::ALL.into_iter().map(Some).chain([None]) {
                for rov in RovState::ALL {
                    for aspa in AspaState::ALL {
                        for by_policy in RovState::ALL.into_iter().map(Some).chain([None]) {
                            let peer = PeerId(u16::MAX - u16::try_from(i).unwrap());
                            let route = Route {
                                peer,
                                verdicts: Verdicts::new(rov, aspa).with_set(by_policy),
                                held,
                                stale: aspa == AspaState::Valid,
                                ..route(attrs, None)
                            };
                            all.push((pool.pack(&route, None, false), route));
                        }
                    }
                }
            }
        }
        pool.check(all.iter().map(|(p, _)| p));
        assert_eq!(pool.used, sets.len());
        for (packed, route) in all {
            assert!(pool.is(&packed, &route));
            assert_eq!(packed.held(), route.held);
            assert_eq!(packed.is_held(), route.held.is_some());
            assert_eq!(packed.is_stale(), route.stale);
            assert_eq!(packed.verdicts(), route.verdicts);
            assert_eq!(packed.has_med(), route.attrs.med_or_0() > 0);
            assert_eq!(pool.next_hop(&packed), route.next_hop());
            let back = pool.unpack(packed);
            assert!(back.same(&route) && back.stale == route.stale);
            pool.release(back.attrs);
            pool.release(route.attrs);
        }
        for a in sets {
            pool.release(a);
        }
        assert_eq!((pool.len(), pool.used, pool.entries.len()), (0, 0, 0));
    }

    #[test]
    fn what_was_received_belongs_to_the_number() {
        let mut pool = AttrPool::default();
        let (after, one, other) = (set(1), set(2), set(3));
        assert!(Arc::ptr_eq(&pool.intern(Arc::clone(&one)), &one));
        let a = pool.pack(&route(&after, Some(&one)), None, false);
        let b = pool.pack(&route(&after, Some(&other)), None, false);
        let c = pool.pack(&route(&after, None), None, false);
        let again = pool.pack(&route(&after, Some(&one)), None, false);
        assert_eq!(a, again);
        assert!(a != b && b != c && a != c);
        assert_eq!(pool.received(&a), one);
        assert_eq!(pool.received(&b), other);
        assert_eq!(pool.received(&c), after);
        assert!(!pool.is(&a, &route(&after, None)));
        // From the middle of the chain, its head and its end.
        pool.unpack(b);
        pool.check([&a, &again, &c].into_iter());
        pool.unpack(c);
        let more = pool.pack(&route(&after, Some(&one)), None, false);
        assert_eq!(more, a);
        for r in [a, again, more] {
            let r = pool.unpack(r);
            pool.release(r.attrs);
        }
        pool.check([].into_iter());
        assert_eq!((pool.len(), pool.used), (2, 2), "those held here");
        // Nothing is left of it for one that comes later.
        let d = pool.pack(&route(&after, None), None, false);
        assert_eq!(pool.received(&d), after);
        pool.release(one);
        assert_eq!(pool.len(), 1);
        pool.check([&d].into_iter());
    }

    /// A policy that takes away all that tells the routes of a peer apart, and
    /// a peer that sends each with a set of its own.
    #[test]
    fn a_set_made_of_many_takes_no_longer() {
        let mut pool = AttrPool::default();
        let after = set(1);
        let received: Vec<_> = (0..1000).map(|i| set(i + 2)).collect();
        let mut packed: Vec<_> = received
            .iter()
            .map(|r| pool.pack(&route(&after, Some(r)), None, false))
            .collect();
        assert_eq!((pool.len(), pool.used), (1, 1000));
        let mut linked = 0;
        let mut at = pool.next(pool.place(&after).unwrap());
        while at != NONE {
            (linked, at) = (linked + 1, pool.next(at));
        }
        // With the first, which one of the routes has.
        assert_eq!(linked + 1, NEAR);
        for (p, r) in packed.iter().zip(&received) {
            assert!(pool.is(p, &route(&after, Some(r))));
        }
        while packed.len() > 3 {
            let gone = packed.swap_remove(packed.len() * 7 / 11);
            pool.unpack(gone);
            pool.check(packed.iter());
        }
    }

    /// Attributes find the set that was made of the same, however the two came, and none that
    /// differs in anything.
    #[test]
    fn attributes_find_their_set_without_one_of_their_own() {
        let plain = set(1).unpack();
        let mut all = vec![plain.clone()];
        let mut with = |change: &dyn Fn(&mut PathAttrs)| {
            let mut a = plain.clone();
            change(&mut a);
            all.push(a);
        };
        let community = |n: u32| Community(65000 << 16 | n);
        with(&|a| a.communities = Box::new([community(1)]));
        with(&|a| a.communities = Box::new([community(1), community(2)]));
        with(&|a| {
            a.large_communities = Box::new([LargeCommunity {
                global: 65000,
                local1: 0,
                local2: 1,
            }]);
        });
        with(&|a| a.as_path = AsPath::sequence(&[Asn(1)]));
        with(&|a| a.as_path = AsPath::sequence(&(1..90).map(Asn).collect::<Vec<_>>()));
        with(&|a| {
            a.next_hop = NextHop::Ipv6 {
                global: "2001:db8::1".parse().unwrap(),
                link_local: None,
            };
        });
        with(&|a| a.nlri_rest = Box::new([1, 2, 3]));
        with(&|a| a.med = None);
        with(&|a| a.med = Some(0));
        with(&|a| a.local_pref = Some(7));
        with(&|a| a.atomic_aggregate = true);
        let mut pool = AttrPool::default();
        // Some as attributes first, some as sets.
        let sets: Vec<Arc<AttrSet>> = (all.iter().enumerate())
            .map(|(i, a)| match i % 2 {
                0 => pool.intern(a.clone()),
                _ => pool.intern(Arc::<AttrSet>::from(a.clone())),
            })
            .collect();
        assert_eq!(pool.len(), all.len());
        for (a, set) in all.iter().zip(&sets) {
            assert!(Arc::ptr_eq(&pool.intern(a.clone()), set), "{a:?}");
            let own = Arc::<AttrSet>::from(a.clone());
            assert_eq!(own, *set);
            assert!(Arc::ptr_eq(&pool.intern(own), set), "{a:?}");
        }
        assert_eq!(pool.len(), all.len());
    }

    #[test]
    fn a_state_is_what_was_put_in() {
        for link in [0, 1, (1 << 28) - 2, NONE] {
            for uses in [0, 1, FULL] {
                for hop in [
                    None,
                    Some(0),
                    Some(65534),
                    Some(65535),
                    Some(65536),
                    Some(NONE),
                ] {
                    let state = State::new(link, uses, hop);
                    // One that does not fit is looked up where it is needed.
                    let hop = hop.filter(|h| *h < 65535);
                    assert_eq!((state.link(), state.uses(), state.hop()), (link, uses, hop));
                    let less = state.with_uses(uses / 2);
                    assert_eq!(
                        (less.link(), less.uses(), less.hop()),
                        (link, uses / 2, hop)
                    );
                }
            }
        }
    }

    /// More routes than an entry can count have another one.
    #[test]
    fn a_full_entry_is_left_for_another() {
        let mut pool = AttrPool::default();
        let r = route(&set(1), None);
        let first = pool.pack(&r, Some(3), false);
        let e = &mut pool.entries[first.at()];
        e.state = e.state.with_uses(FULL);
        let (a, b) = (pool.pack(&r, None, false), pool.pack(&r, None, false));
        assert_eq!(a, b);
        assert_ne!(a.at(), first.at());
        assert_eq!(pool.entries[first.at()].state.uses(), FULL);
        for p in [&a, &b] {
            assert!(pool.is(p, &r) && pool.same_hop(p, &first));
        }
        let e = &mut pool.entries[first.at()];
        e.state = e.state.with_uses(1);
        pool.check([&first, &a, &b].into_iter());
        for p in [a, first, b] {
            pool.unpack(p);
        }
        pool.check([].into_iter());
        assert_eq!((pool.used, pool.twins.len()), (1, 0));
    }

    #[test]
    fn a_held_number_keeps_its_set() {
        let mut pool = AttrPool::default();
        let a = pool.intern(set(1));
        let received = pool.intern(set(2));
        // Held alone, with a route, and with one that came otherwise.
        let one = pool.hold(&a);
        let plain = pool.pack(&route(&a, None), Some(3), false);
        let changed = pool.pack(&route(&a, Some(&received)), None, false);
        let two = pool.hold(&a);
        assert!(Arc::ptr_eq(pool.held(&two), &a));
        pool.check_with([&plain, &changed].into_iter(), [&one, &two].into_iter());
        assert_eq!(pool.hop(&plain), (Some(3), true));
        // The routes go, and nobody else has the set: it stays, through a sweep too.
        for packed in [plain, changed] {
            let gone = pool.unpack(packed);
            pool.release(gone.attrs);
        }
        pool.release(received);
        pool.release(a);
        pool.sweep();
        assert_eq!(pool.len(), 1);
        pool.check_with([].into_iter(), [&one, &two].into_iter());
        assert_eq!(pool.held(&one).med(), Some(1));
        // It goes with the last number.
        let gone = pool.let_go(one);
        pool.release(gone);
        assert_eq!(pool.len(), 1);
        let gone = pool.let_go(two);
        pool.release(gone);
        assert!(pool.is_empty() && pool.entries.is_empty());
    }

    #[test]
    fn a_full_entry_has_a_twin_for_what_is_held() {
        let mut pool = AttrPool::default();
        let a = pool.intern(set(1));
        let first = pool.hold(&a);
        // As if there were that many.
        let state = &mut pool.entries[index(first.0)].state;
        *state = state.with_uses(FULL);
        let (two, three) = (pool.hold(&a), pool.hold(&a));
        assert!(two.0 != first.0 && two == three);
        assert!(Arc::ptr_eq(pool.held(&two), &a));
        let state = &mut pool.entries[index(first.0)].state;
        *state = state.with_uses(1);
        pool.check_with([].into_iter(), [&first, &two, &three].into_iter());
        for held in [two, first, three] {
            let gone = pool.let_go(held);
            pool.release(gone);
        }
        pool.release(a);
        assert!(pool.is_empty() && pool.entries.is_empty());
    }

    #[test]
    fn a_set_in_another_pool_is_not_mistaken() {
        let (mut a, mut b) = (AttrPool::default(), AttrPool::default());
        let (one, two) = (set(1), set(2));
        let mut held = vec![
            a.pack(&route(&one, None), None, false),
            a.pack(&route(&two, None), None, false),
        ];
        // Entry 1 of `a`, and there is none in `b`; then entry 0 of `b`, which is
        // that of another set in `a`.
        let there = b.pack(&route(&two, None), None, false);
        assert!(Arc::ptr_eq(b.attrs(&there), &two));
        held.push(a.pack(&route(&two, None), None, false));
        a.check(held.iter());
        for p in held {
            a.unpack(p);
        }
        b.check([&there].into_iter());
    }

    /// What several pools have together goes from each with its own last route.
    #[test]
    fn a_common_set_goes_from_each_pool_by_itself() {
        for common in [Common::default(), Common::table()] {
            let common = Arc::new(common);
            let (mut a, mut b) = (AttrPool::default(), AttrPool::default());
            a.set_common(Some(Arc::clone(&common)));
            b.set_common(Some(Arc::clone(&common)));
            let one = a.intern(set(1));
            let same = b.intern(set(1));
            assert!(Arc::ptr_eq(&one, &same));
            // What policy made of it for one of them is another.
            let (two, three) = (a.intern(set(2)), b.intern(set(3)));
            assert_ne!(two, three);
            a.set_common(None);
            b.set_common(None);
            drop(common);
            let mut routes: Vec<_> = (0..3)
                .map(|_| a.pack(&route(&one, None), None, false))
                .collect();
            let there = b.pack(&route(&same, None), None, false);
            a.check(routes.iter());
            b.check([&there].into_iter());
            for set in [two, three, one, same] {
                a.release(Arc::clone(&set));
                b.release(set);
            }
            assert_eq!((a.len(), b.len()), (1, 1));
            while let Some(r) = routes.pop() {
                let r = a.unpack(r);
                a.release(r.attrs);
            }
            assert_eq!((a.len(), a.used, b.len()), (0, 0, 1));
            let r = b.unpack(there);
            assert_eq!(Arc::strong_count(&r.attrs), 2, "that of `b` and this one");
            b.release(r.attrs);
            assert_eq!((b.len(), b.used), (0, 0));
        }
    }

    #[test]
    fn no_entry_has_a_spare_number() {
        let spare = [0, 1, 2].map(SetNumber::spare);
        assert!(spare[0] != spare[1] && spare[0] != spare[2] && spare[1] != spare[2]);
        for n in spare {
            assert!(std::panic::catch_unwind(move || SetNumber::new(n.0)).is_err());
        }
        assert_eq!(SetNumber::new(u32::MAX - 3), SetNumber::of(u32::MAX - 3));
        assert_eq!(SetNumber::new(0), SetNumber::of(0));
    }
}
