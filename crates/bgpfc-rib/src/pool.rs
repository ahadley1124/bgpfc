//! The attributes of the routes in the tables, by number.
//!
//! A route is what the RIB has most of: a million for each neighbor with a full
//! table. So the tables hold it as a [`Packed`], eight octets with nothing
//! outside, and what it shares with others, its attributes, stays here under a
//! number of 28 bits. A number stands for two sets: the one import policy made
//! and the one the peer sent. Routes that came with the same attributes and that
//! policy treated alike have one number, and what the peer sent costs a route
//! nothing, whether policy leaves its routes alone or changes each of them.
//!
//! A [`Route`] is the same in full, to work with. [`AttrPool::pack`] turns one
//! into the other, and [`AttrPool::open`] shows what is packed.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use crate::Held;
use crate::attr_set::AttrSet;
use crate::nexthop::Target;
use crate::store::{Hint, PeerId, Route, Verdicts};

/// No entry of a pool.
const NONE: u32 = u32::MAX;

/// How many entries of one set after policy are looked at for the set received.
/// More than that share nothing, which costs memory but no time.
const NEAR: usize = 8;

/// Where a set is in the pool of the RIB that interned it. Not one of the
/// attributes: sets that differ in it alone are equal.
pub(crate) struct Place(AtomicU32);

impl Default for Place {
    fn default() -> Self {
        Place(AtomicU32::new(NONE))
    }
}

/// What two sets of attributes are to the routes that have them.
#[derive(Debug, Default)]
struct Entry {
    /// After import policy; `None` while the entry is free.
    attrs: Option<Arc<AttrSet>>,
    /// As the peer sent them, where policy changed them.
    received: Option<Arc<AttrSet>>,
    /// How many routes have them.
    routes: u32,
    /// The next entry with the same `attrs`, or the next free one.
    next: u32,
}

// There is one for each set of attributes: a full table has a fifth or a sixth as
// many as routes.
const _: () = assert!(size_of::<Entry>() == 24);

/// The sets of attributes that routes in the tables have.
#[derive(Debug)]
pub(crate) struct AttrPool {
    entries: Vec<Entry>,
    /// The first free entry.
    free: u32,
    /// How many are not.
    used: usize,
}

impl Default for AttrPool {
    fn default() -> Self {
        AttrPool {
            entries: Vec::new(),
            free: NONE,
            used: 0,
        }
    }
}

/// A route as the tables hold it: the number of its attributes, its peer, and in
/// 16 bits what validation says of it, why it is held if it is, whether it is
/// stale, and the glimpse of its attributes ([`Hint`]) that the number leaves room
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
    /// (1), and the lower half of the tag (3).
    bits: u16,
}

const _: () = assert!(size_of::<Packed>() == 8);

impl Packed {
    const HELD: u32 = 7;
    const STALE: u16 = 1 << 11;
    const MED: u16 = 1 << 12;
    const TAG: u32 = 13;

    fn new(set: u32, route: &Route, hint: Hint) -> Packed {
        // invariant: 268 million sets of attributes, each with a hundred octets of
        // its own, are more than a machine that runs a router holds.
        assert!(set < 1 << 28, "invariant: fewer than 2^28 attribute sets");
        let tag = hint.next_hop();
        let mut packed = Packed {
            set: set << 4 | u32::from(tag >> 3),
            peer: route.peer,
            bits: route.verdicts.bits() | u16::from(tag & 7) << Packed::TAG,
        };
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

    /// Whether its next hop may be that of `hint`.
    fn may_use(&self, hint: Hint) -> bool {
        // invariant: four bits.
        let high = u8::try_from(self.set & 0xf).unwrap_or_default();
        let low = u8::try_from(self.bits >> Packed::TAG).unwrap_or_default();
        hint.next_hop() == high << 3 | low
    }

    fn at(&self) -> usize {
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

fn same(a: Option<&Arc<AttrSet>>, b: Option<&Arc<AttrSet>>) -> bool {
    a.map(Arc::as_ptr) == b.map(Arc::as_ptr)
}

impl AttrPool {
    /// `route` as the tables hold it.
    ///
    /// Time: O(1).
    pub(crate) fn pack(&mut self, route: &Route) -> Packed {
        let hint = Hint::of(&route.attrs);
        let head = route.attrs.place().0.load(Relaxed);
        // One of another pool, or of an entry that is another's by now, says
        // nothing.
        let head = Some(head).filter(|&h| {
            let entry = self.entries.get(index(h));
            entry.is_some_and(|e| same(e.attrs.as_ref(), Some(&route.attrs)))
        });
        let (mut at, mut seen) = (head.unwrap_or(NONE), 0);
        while at != NONE && seen < NEAR {
            // invariant: a chain leads through entries.
            let e = &mut self.entries[index(at)];
            if same(e.received.as_ref(), route.received.as_ref()) {
                e.routes += 1;
                return Packed::new(at, route, hint);
            }
            (at, seen) = (e.next, seen + 1);
        }
        let linked = seen < NEAR;
        let entry = Entry {
            attrs: Some(Arc::clone(&route.attrs)),
            received: route.received.clone(),
            routes: 1,
            next: head.filter(|_| linked).unwrap_or(NONE),
        };
        let at = if self.free == NONE {
            self.entries.push(entry);
            // invariant: `Packed::new` has fewer.
            u32::try_from(self.entries.len() - 1).unwrap()
        } else {
            let at = self.free;
            // invariant: the free ones are a chain too.
            let e = &mut self.entries[index(at)];
            self.free = e.next;
            *e = entry;
            at
        };
        self.used += 1;
        if linked {
            route.attrs.place().0.store(at, Relaxed);
        }
        Packed::new(at, route, hint)
    }

    /// The route in full, given back: the sets are for the caller to release.
    ///
    /// Time: O(1).
    pub(crate) fn unpack(&mut self, packed: Packed) -> Route {
        let route = self.open(&packed);
        let at = packed.into_number();
        let e = &mut self.entries[at];
        e.routes -= 1;
        if e.routes == 0 {
            self.drop_entry(at);
        }
        route
    }

    fn drop_entry(&mut self, at: usize) {
        let e = std::mem::take(&mut self.entries[at]);
        // invariant: as `Packed::new` has it.
        let own = u32::try_from(at).unwrap();
        // invariant: it was in use.
        let head = &e.attrs.as_ref().unwrap().place().0;
        if head.load(Relaxed) == own {
            head.store(e.next, Relaxed);
        } else {
            // One that is not in the chain finds itself nowhere in it.
            let mut before = head.load(Relaxed);
            for _ in 0..NEAR {
                let Some(b) = self.entries.get_mut(index(before)) else {
                    break;
                };
                if b.next == own && b.attrs.is_some() {
                    b.next = e.next;
                    break;
                }
                before = b.next;
            }
        }
        self.used -= 1;
        if self.used == 0 {
            // The last one: back to nothing.
            self.entries = Vec::new();
            self.free = NONE;
            return;
        }
        self.entries[at].next = self.free;
        self.free = own;
    }

    /// The route in full.
    ///
    /// Time: O(1).
    pub(crate) fn open(&self, packed: &Packed) -> Route {
        let e = self.entry(packed);
        Route {
            attrs: Arc::clone(self.attrs(packed)),
            received: e.received.clone(),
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

    /// Its attributes as import policy gave them.
    ///
    /// Time: O(1).
    pub(crate) fn attrs(&self, packed: &Packed) -> &Arc<AttrSet> {
        // invariant: an entry in use has them.
        self.entry(packed).attrs.as_ref().unwrap()
    }

    /// Its attributes as its peer sent them.
    ///
    /// Time: O(1).
    pub(crate) fn received(&self, packed: &Packed) -> &Arc<AttrSet> {
        (self.entry(packed).received.as_ref()).unwrap_or_else(|| self.attrs(packed))
    }

    /// The next hop it is used with ([`Route::next_hop`]).
    ///
    /// Time: O(1).
    pub(crate) fn next_hop(&self, packed: &Packed) -> Target {
        self.attrs(packed).target()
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
            && same(Some(self.attrs(packed)), Some(&route.attrs))
            && same(
                self.entry(packed).received.as_ref(),
                route.received.as_ref(),
            )
    }

    /// Heap octets.
    ///
    /// Time: O(1).
    #[cfg(feature = "profiling")]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.entries.capacity() * size_of::<Entry>()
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
            assert!(self.uses(r, self.next_hop(r), Hint::of(self.attrs(r))));
        }
        for (at, e) in self.entries.iter().enumerate() {
            assert_eq!(have.get(&at).copied().unwrap_or(0), e.routes, "{at}");
            assert_eq!(e.attrs.is_some(), e.routes > 0, "{at}");
        }
        assert_eq!(have.len(), self.used);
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
        Arc::new(AttrSet::from(PathAttrs {
            signed: None,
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
        }))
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
                            all.push((pool.pack(&route), route));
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
        }
        assert_eq!((pool.used, pool.entries.len()), (0, 0));
    }

    #[test]
    fn what_was_received_belongs_to_the_number() {
        let mut pool = AttrPool::default();
        let (after, one, other) = (set(1), set(2), set(3));
        let a = pool.pack(&route(&after, Some(&one)));
        let b = pool.pack(&route(&after, Some(&other)));
        let c = pool.pack(&route(&after, None));
        let again = pool.pack(&route(&after, Some(&one)));
        assert_eq!(a, again);
        assert!(a != b && b != c && a != c);
        assert!(Arc::ptr_eq(pool.received(&a), &one));
        assert!(Arc::ptr_eq(pool.received(&b), &other));
        assert!(Arc::ptr_eq(pool.received(&c), &after));
        assert!(!pool.is(&a, &route(&after, None)));
        // From the middle of the chain, its head and its end.
        pool.unpack(b);
        pool.check([&a, &again, &c].into_iter());
        pool.unpack(c);
        let more = pool.pack(&route(&after, Some(&one)));
        assert_eq!(more, a);
        for r in [a, again, more] {
            pool.unpack(r);
        }
        assert_eq!(pool.used, 0);
        // Nothing is left of it for one that comes later.
        let d = pool.pack(&route(&after, None));
        assert!(Arc::ptr_eq(pool.received(&d), &after));
        assert_eq!(Arc::strong_count(&one), 1);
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
            .map(|r| pool.pack(&route(&after, Some(r))))
            .collect();
        assert_eq!(pool.used, 1000);
        let mut linked = 0;
        let mut at = after.place().0.load(Relaxed);
        while at != NONE {
            (linked, at) = (linked + 1, pool.entries[index(at)].next);
        }
        assert_eq!(linked, NEAR);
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
        let mut held = vec![a.pack(&route(&one, None)), a.pack(&route(&two, None))];
        // Entry 1 of `a`, and there is none in `b`; then entry 0 of `b`, which is
        // that of another set in `a`.
        let there = b.pack(&route(&two, None));
        assert!(Arc::ptr_eq(b.attrs(&there), &two));
        held.push(a.pack(&route(&two, None)));
        a.check(held.iter());
        for p in held {
            a.unpack(p);
        }
        b.check([&there].into_iter());
    }
}
