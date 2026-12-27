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
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use bgpfc_rpki::RouteOrigin;
use bgpfc_sys::fetch;
use bgpfc_wire::types::Asn;

use crate::Held;
use crate::attr_set::{AttrSet, Undo};
use crate::lists::ListPool;
use crate::nexthop::Target;
use crate::prefix_map::{Buckets, Key};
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
    /// What makes the set the peer sent of it, by its place in [`Undos`]; `NONE` where
    /// policy left it alone.
    received: u32,
    /// How many routes have it.
    uses: u32,
    /// The next entry with the same `attrs`, all of which begin with the one in the
    /// index; or the next free one.
    next: u32,
    /// Which of the next hops in use theirs is ([`crate::nexthop::NextHops`]),
    /// if that was known when a route last got the number.
    hop: u32,
}

const _: () = assert!(size_of::<Entry>() == 32);

impl Entry {
    /// Whether no route has it, nor, where the count of the holders does not say so, another
    /// entry with the same set.
    fn is_idle(&self, common: bool) -> bool {
        self.uses == 0 && (!common || self.next == NONE)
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

/// The sets of attributes, each once however many routes have it, and the numbers
/// that routes in the tables have for them.
#[derive(Debug)]
pub struct AttrPool<S = RandomState> {
    entries: Vec<Entry>,
    undos: Undos,
    /// The communities of the sets.
    lists: ListPool,
    /// While routes are judged again, for some entries the set that their routes came with
    /// ([`AttrPool::open_again`]); nothing otherwise.
    undone: Vec<Option<(u32, Arc<AttrSet>)>>,
    /// The first free entry.
    free: u32,
    /// How many entries are not.
    used: usize,
    /// The numbers of the sets by what they hash to. The hash is keyed
    /// (`RandomState`), so a peer cannot choose sets that collide.
    index: Buckets<u32, u32>,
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

impl Key for u32 {
    fn mix(self, _: [u64; 2]) -> u64 {
        // A hash already.
        u64::from(self)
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
            undos: Undos::default(),
            lists: ListPool::default(),
            undone: Vec::new(),
            free: NONE,
            used: 0,
            index: Buckets::default(),
            hasher,
            swept_at: 0,
            common: None,
            last: AtomicU32::new(NONE),
        }
    }

    /// The shared instance of `attrs`.
    ///
    /// Time: O(a), a the size of the attributes.
    pub fn intern(&mut self, attrs: impl Into<Arc<AttrSet>>) -> Arc<AttrSet> {
        let attrs = attrs.into();
        if self.place(&attrs).is_some() {
            return attrs;
        }
        let hash = self.hash(&attrs);
        let there = self.index.find_by(hash, |n| {
            // invariant: the index has the numbers of entries in use.
            self.entries[index(*n)].attrs.as_ref() == Some(&attrs)
        });
        if let Some(there) = there.and_then(|n| self.entries[index(*n)].attrs.as_ref()) {
            return Arc::clone(there);
        }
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
    fn hash(&self, attrs: &AttrSet) -> u32 {
        let hash = self.hasher.hash_one(attrs) & u64::from(u32::MAX);
        // invariant: 32 bits.
        u32::try_from(hash).unwrap_or_default()
    }

    /// The number of `attrs`, if they are this pool's.
    fn place(&self, attrs: &Arc<AttrSet>) -> Option<u32> {
        let ours = |n: &u32| {
            let there = self.entries.get(index(*n)).and_then(|e| e.attrs.as_ref());
            there.is_some_and(|a| Arc::ptr_eq(a, attrs))
        };
        match attrs.place().0.load(Relaxed) {
            // In no pool yet.
            NONE => None,
            n if ours(&n) => Some(n),
            // Another pool has it too.
            _ => {
                let last = Some(self.last.load(Relaxed)).filter(ours);
                last.or_else(|| {
                    let n = self.index.find_by(self.hash(attrs), ours).copied()?;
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
            received: NONE,
            uses: 0,
            next: NONE,
            hop: NONE,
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
        self.free = e.next;
        *e = entry;
        self.forget_undone(n);
        n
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
        let hop = hop.unwrap_or(NONE);
        let first = self.number(&route.attrs);
        let (mut at, mut seen) = (first, 0);
        while at != NONE && seen < NEAR {
            // invariant: a chain leads through entries.
            if self.came_as(&self.entries[index(at)], route.received.as_ref()) {
                let e = &mut self.entries[index(at)];
                (e.uses, e.hop) = (e.uses + 1, hop);
                return Packed::new(at, of, hint);
            }
            (at, seen) = (self.entries[index(at)].next, seen + 1);
        }
        let received =
            (route.received.as_ref()).map_or(NONE, |r| self.undos.add(Undo::new(r, &route.attrs)));
        let e = &mut self.entries[index(first)];
        if e.uses == 0 {
            // No route has it, whatever it stood for.
            let before = std::mem::replace(&mut e.received, received);
            (e.uses, e.hop) = (1, hop);
            self.undos.give_back(before);
            self.forget_undone(first);
            return Packed::new(first, of, hint);
        }
        let entry = Entry {
            attrs: e.attrs.clone(),
            received,
            uses: 1,
            next: if seen < NEAR { e.next } else { NONE },
            hop,
        };
        let n = self.put(entry);
        if seen < NEAR {
            // invariant: it is there as it was.
            let first = self.place(&route.attrs).unwrap();
            self.entries[index(first)].next = n;
        }
        Packed::new(n, of, hint)
    }

    /// Whether `e` stands for a route that came with `received`, `None` being its own
    /// attributes.
    fn came_as(&self, e: &Entry, received: Option<&Arc<AttrSet>>) -> bool {
        match (self.undos.get(e.received), received) {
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
        let at = packed.into_number();
        let e = &mut self.entries[at];
        e.uses -= 1;
        if e.uses == 0 {
            self.unlink(at);
        }
        route
    }

    /// Take out an entry that no route has, unless it is the one in the index: that stays
    /// while its set does.
    fn unlink(&mut self, at: usize) {
        // invariant: as `Packed::new` has it.
        let own = u32::try_from(at).unwrap();
        let next = self.entries[at].next;
        // invariant: the entry of a set stays while others have the set.
        let first = self.entries[at].attrs.as_ref().and_then(|a| self.place(a));
        if first == Some(own) {
            return;
        }
        // One that is not in the chain finds itself nowhere in it.
        let mut before = first.unwrap_or(NONE);
        for _ in 0..NEAR {
            let Some(b) = self.entries.get_mut(index(before)) else {
                break;
            };
            if b.next == own {
                b.next = next;
                break;
            }
            before = b.next;
        }
        self.free(at);
    }

    fn free(&mut self, at: usize) {
        // invariant: as `Packed::new` has it.
        let own = u32::try_from(at).unwrap();
        self.used -= 1;
        self.undos.give_back(self.entries[at].received);
        if self.used == 0 {
            // The last one: back to nothing.
            self.entries = Vec::new();
            self.lists = ListPool::default();
            self.free = NONE;
            return;
        }
        self.entries[at] = Entry {
            attrs: None,
            received: NONE,
            uses: 0,
            next: self.free,
            hop: NONE,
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
            && self.entries[index(n)].is_idle(common)
        {
            self.drop_set(n);
        }
        drop(attrs);
    }

    fn drop_set(&mut self, n: u32) {
        // invariant: the entry of a set has it.
        let hash = self.hash(self.entries[index(n)].attrs.as_ref().unwrap());
        self.index.remove_by(hash, |m| *m == n);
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
            if (common || Arc::strong_count(attrs) == 1) && e.is_idle(common) {
                // invariant: as `Packed::new` has it, so never `NONE`.
                self.drop_set(u32::try_from(at).unwrap_or(NONE));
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
        self.undos.get(self.entry(packed).received)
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

    /// Which of the next hops in use its is, if that is known, and whether other
    /// routes have its number too: without a look at its attributes.
    ///
    /// Time: O(1).
    pub(crate) fn hop(&self, packed: &Packed) -> (Option<u32>, bool) {
        let e = self.entry(packed);
        (Some(e.hop).filter(|h| *h != NONE), e.uses > 1)
    }

    /// Give `packed` back where others have its number ([`AttrPool::hop`]): there
    /// is nothing to release.
    ///
    /// Time: O(1).
    pub(crate) fn drop_one(&mut self, packed: Packed) {
        let e = &mut self.entries[packed.into_number()];
        debug_assert!(e.uses > 1);
        e.uses -= 1;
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
        self.entry(packed).uses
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

    /// Heap octets, but for the sets themselves.
    ///
    /// Time: O(n).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.entries.capacity() * size_of::<Entry>()
            + self.undos.all.capacity() * size_of::<(Option<Arc<Undo>>, u32)>()
            + self.undos.places.len() * size_of::<Undo>()
            + self.index.heap_bytes()
            + self.lists.heap_bytes()
    }

    /// Check that `routes`, all there are, are what the entries say.
    ///
    /// Time: O(n).
    #[cfg(test)]
    pub(crate) fn check<'a>(&self, routes: impl Iterator<Item = &'a Packed>) {
        let mut have = std::collections::HashMap::<usize, u32>::new();
        for r in routes {
            *have.entry(r.at()).or_default() += 1;
            assert_eq!(Hint::of(self.attrs(r)).has_med(), r.has_med());
            assert!(self.used(r).received().exports_as(&self.received(r)));
            assert!(self.uses(r, self.next_hop(r), Hint::of(self.attrs(r))));
        }
        let (mut used, mut sets) = (0, 0);
        let mut undone = std::collections::HashMap::<usize, u32>::new();
        for (at, e) in self.entries.iter().enumerate() {
            assert_eq!(have.get(&at).copied().unwrap_or(0), e.uses, "{at}");
            let Some(attrs) = &e.attrs else {
                assert_eq!(e.uses, 0, "{at}");
                continue;
            };
            used += 1;
            let first = index(self.place(attrs).unwrap());
            if e.received != NONE {
                *undone.entry(index(e.received)).or_default() += 1;
            }
            if first != at {
                assert!(e.uses > 0, "{at}");
                continue;
            }
            sets += 1;
            let same = |n: &u32| index(*n) == at;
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
    use bgpfc_wire::mp::NextHop;

    use super::*;
    use crate::attrs::PathAttrs;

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
        let mut at = pool.entries[index(pool.place(&after).unwrap())].next;
        while at != NONE {
            (linked, at) = (linked + 1, pool.entries[index(at)].next);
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
}
