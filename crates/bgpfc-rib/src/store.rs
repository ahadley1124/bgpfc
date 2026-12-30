//! How the RIB holds routes. A full table has a million destinations or
//! more, so what one costs is what the RIB costs: a destination is 16
//! octets in its table, with its first route inline and no allocation of
//! its own until a second peer sends a route to it, and a route is 8
//! ([`Packed`]).

use std::mem;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use bgpfc_rpki::{AspaState, RovState};
use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::types::AddressFamily;

use crate::Held;
use crate::ahead::GROUP;
use crate::attr_set::AttrSet;
use crate::memory::MemoryUse;
use crate::nexthop::Target;
use crate::pool::{AttrPool, Packed};
use crate::prefix_map::{Key, Map, PrefixMap};
use crate::slab::{Slab, Slice};

/// A peer's slot in the RIB's peer table. A route names its peer by slot;
/// a slot is reused only after every route naming it has been removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PeerId(pub(crate) u16);

impl PeerId {
    /// Time: O(1).
    pub(crate) fn index(self) -> usize {
        usize::from(self.0)
    }

    /// The slot at `i` of the peer table.
    ///
    /// Time: O(1).
    pub(crate) fn at(i: usize) -> PeerId {
        // invariant: bgpfcd has threads for each peer, and a configuration no
        // more than 60000 of them.
        PeerId(u16::try_from(i).expect("invariant: fewer than 2^16 peers"))
    }
}

/// What validation says of a route as received: its RFC 6811 §2 state, and
/// its ASPA verdict, `disabled` where none was made; and the state import
/// policy set, if it set one (RFC 6811 §3), the one the route is used with in
/// place of the one looked up. All in seven bits, which is the room that a
/// [`Packed`] route has for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Verdicts(u8);

impl Verdicts {
    /// Time: O(1).
    pub(crate) const fn new(rov: RovState, aspa: AspaState) -> Verdicts {
        // Declaration order, as in `ALL`; each has four values.
        Verdicts(rov as u8 | (aspa as u8) << 2)
    }

    /// The same with `set` as the state import policy set.
    ///
    /// Time: O(1).
    pub(crate) const fn with_set(self, set: Option<RovState>) -> Verdicts {
        let set = match set {
            None => 0,
            Some(rov) => rov as u8 + 1,
        };
        Verdicts(self.0 & 0xf | set << 4)
    }

    /// All of it, in seven bits.
    ///
    /// Time: O(1).
    pub(crate) fn bits(self) -> u16 {
        u16::from(self.0)
    }

    /// What [`Verdicts::bits`] were of.
    ///
    /// Time: O(1).
    pub(crate) fn of_bits(bits: u16) -> Verdicts {
        // invariant: seven bits.
        Verdicts(u8::try_from(bits).unwrap_or_default())
    }

    /// The state import policy set.
    ///
    /// Time: O(1).
    pub(crate) fn rov_set(self) -> Option<RovState> {
        RovState::ALL
            .get(usize::from(self.0 >> 4).checked_sub(1)?)
            .copied()
    }

    /// Time: O(1).
    pub(crate) fn rov(self) -> RovState {
        RovState::ALL[usize::from(self.0 & 3)]
    }

    /// The state the route is used with: the one import policy set, else the one
    /// the lookup gave it.
    ///
    /// Time: O(1).
    pub(crate) fn used(self) -> RovState {
        self.rov_set().unwrap_or(self.rov())
    }

    /// Time: O(1).
    pub(crate) fn aspa(self) -> AspaState {
        AspaState::ALL[usize::from(self.0 >> 2 & 3)]
    }
}

/// A glimpse of a route's attributes, which are somewhere else in memory: most
/// questions about the routes of a destination end here. In a full table each
/// look at the attributes themselves is a wait for main memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hint(u8);

impl Hint {
    /// The route has a `MULTI_EXIT_DISC` other than 0.
    const MED: u8 = 0x80;

    /// Time: O(1).
    pub(crate) fn of(attrs: &AttrSet) -> Hint {
        let med = attrs.med_or_0() > 0;
        Hint(Hint::tag(attrs.next_hop_addr()) | if med { Hint::MED } else { 0 })
    }

    /// The hint of a route through `addr`, as far as its next hop goes.
    ///
    /// Time: O(1).
    pub(crate) fn through(addr: IpAddr) -> Hint {
        Hint(Hint::tag(addr))
    }

    /// Six bits of a next hop.
    fn tag(addr: IpAddr) -> u8 {
        let octets = match addr {
            IpAddr::V4(a) => a.octets(),
            IpAddr::V6(a) => {
                let o = a.octets();
                [o[7], o[13], o[14], o[15]]
            }
        };
        octets.iter().fold(0, |t: u8, o| t.rotate_left(3) ^ o) & 0x3f
    }

    /// Whether the route has a MED that another route's can be lower than.
    ///
    /// Time: O(1).
    pub(crate) fn has_med(self) -> bool {
        self.0 & Hint::MED != 0
    }

    /// What it says of the next hop, in six bits.
    ///
    /// Time: O(1).
    pub(crate) fn next_hop(self) -> u8 {
        self.0 & !Hint::MED
    }
}

/// One route in an Adj-RIB-In: as its peer sent it, and as import policy
/// made it (RFC 4271 §3.2, §9.1.1), with its RFC 6811 validation state. The
/// tables hold it as a [`Packed`].
#[derive(Clone, Debug)]
pub(crate) struct Route {
    /// Its attributes as import policy gave them, shared with every route
    /// that has the same ones; as received for a route held for its
    /// validation state, which policy judges again when that changes. A
    /// route held for its next hop keeps the policy's: it is a candidate
    /// as it is once the next hop resolves.
    pub(crate) attrs: Arc<AttrSet>,
    /// Its attributes as its peer sent them, when import policy changed
    /// them: import policy runs on these again when the route's
    /// validation state changes. `None` when they are `attrs`.
    pub(crate) received: Option<Arc<AttrSet>>,
    /// The peer it came from.
    pub(crate) peer: PeerId,
    /// Its validation verdicts, on the route as received.
    pub(crate) verdicts: Verdicts,
    /// Why the Adj-RIB-In holds the route but it is no candidate (RFC
    /// 6811 §2, RFC 4271 §9.1.2), if it is not one: import policy rejected
    /// it for its validation state alone, enforcement rules out the state
    /// it is used with, or its next hop does not resolve. A destination
    /// keeps these after its candidates.
    pub(crate) held: Option<Held>,
    /// The session it came over ended and the route is kept until its peer
    /// sends it again (RFC 4724 §4.2): "stale routing information", which
    /// the decision process and forwarding treat like any other.
    pub(crate) stale: bool,
}

impl Route {
    /// Whether `other` is the same route: same peer, same attribute set.
    ///
    /// Time: O(1).
    pub(crate) fn same(&self, other: &Route) -> bool {
        self.peer == other.peer && Arc::ptr_eq(&self.attrs, &other.attrs)
    }

    /// Whether `other` has the same validation verdicts, and is used with
    /// the same state, which export policy may look at.
    ///
    /// Time: O(1).
    pub(crate) fn same_state(&self, other: &Route) -> bool {
        self.verdicts == other.verdicts
    }

    /// The validation state the route is used with.
    ///
    /// Time: O(1).
    pub(crate) fn effective_rov(&self) -> RovState {
        self.verdicts.used()
    }

    /// Whether the kernel shares its packets among several next hops, as those of a route of our
    /// own with many.
    ///
    /// Time: O(1).
    pub(crate) fn goes_several_ways(&self) -> bool {
        (self.attrs.extra()).is_some_and(|e| e.hops.as_ref().is_some_and(|h| h.len() > 1))
    }

    /// The attributes as the peer sent them.
    ///
    /// Time: O(1).
    pub(crate) fn received(&self) -> &Arc<AttrSet> {
        self.received.as_ref().unwrap_or(&self.attrs)
    }

    /// The next hop the route is used with, the key of the next-hop index:
    /// that of its attributes after import policy, the global address for
    /// IPv6, with its label or SID.
    ///
    /// Time: O(1).
    pub(crate) fn next_hop(&self) -> Target {
        self.attrs.target()
    }
}

/// A route and the Path Identifier its peer sent it with (RFC 7911 §3).
/// Only a destination with a route from a peer that sends identifiers
/// holds these; every other route is held as a plain [`Packed`], which has
/// no room for one.
#[derive(Debug)]
pub(crate) struct PathRoute {
    pub(crate) route: Packed,
    /// The identifier, zero for a route whose peer sent none.
    pub(crate) id: u32,
}

/// A route, or one with its Path Identifier, and when it last changed, while that is kept
/// ([`crate::Rib::set_times`]).
#[derive(Debug)]
pub(crate) struct Timed<T> {
    pub(crate) of: T,
    /// As [`crate::times`] counts, zero for a route of which it is not known.
    pub(crate) at: u32,
}

/// What a destination holds a route as: a [`Packed`], where the identifier
/// is zero, or a [`PathRoute`], or either [`Timed`].
pub(crate) trait Member: Sized {
    /// What is in a slot that no route is in.
    const NOTHING: Self;

    /// The same where a free slice of a [`Slab`] begins, with where the next one does.
    fn hole(next: u16) -> Self {
        Self::new(Packed::hole(next), 0, 0)
    }

    fn new(route: Packed, id: u32, at: u32) -> Self;
    fn route(&self) -> &Packed;
    fn route_mut(&mut self) -> &mut Packed;
    /// The Path Identifier, zero for a route sent without one.
    fn id(&self) -> u32;
    /// When it last changed, zero if that is not kept.
    fn time(&self) -> u32;
    /// Say when, where there is room for it.
    fn set_at(&mut self, at: u32);
    fn into_route(self) -> Packed;
}

impl Member for Packed {
    const NOTHING: Packed = Packed::NOTHING;

    fn new(route: Packed, _: u32, _: u32) -> Packed {
        route
    }
    fn route(&self) -> &Packed {
        self
    }
    fn route_mut(&mut self) -> &mut Packed {
        self
    }
    fn id(&self) -> u32 {
        0
    }
    fn time(&self) -> u32 {
        0
    }
    fn set_at(&mut self, _: u32) {}
    fn into_route(self) -> Packed {
        self
    }
}

impl Member for PathRoute {
    const NOTHING: PathRoute = PathRoute {
        route: Packed::NOTHING,
        id: 0,
    };

    fn new(route: Packed, id: u32, _: u32) -> PathRoute {
        PathRoute { route, id }
    }
    fn route(&self) -> &Packed {
        &self.route
    }
    fn route_mut(&mut self) -> &mut Packed {
        &mut self.route
    }
    fn id(&self) -> u32 {
        self.id
    }
    fn time(&self) -> u32 {
        0
    }
    fn set_at(&mut self, _: u32) {}
    fn into_route(self) -> Packed {
        self.route
    }
}

impl<T: Member> Member for Timed<T> {
    const NOTHING: Timed<T> = Timed {
        of: T::NOTHING,
        at: 0,
    };

    fn new(route: Packed, id: u32, at: u32) -> Timed<T> {
        Timed {
            of: T::new(route, id, at),
            at,
        }
    }
    fn route(&self) -> &Packed {
        self.of.route()
    }
    fn route_mut(&mut self) -> &mut Packed {
        self.of.route_mut()
    }
    fn id(&self) -> u32 {
        self.of.id()
    }
    fn time(&self) -> u32 {
        self.at
    }
    fn set_at(&mut self, at: u32) {
        self.at = at;
    }
    fn into_route(self) -> Packed {
        self.of.into_route()
    }
}

/// Run `$body` with `$s` bound to the slots of `$dest`, whichever form it has.
macro_rules! slots {
    ($dest:expr, $s:ident => $body:expr) => {
        match $dest.slots() {
            Slots::Many($s) => $body,
            Slots::ManyTimed($s) => $body,
            Slots::Paths($s) => $body,
            Slots::PathsTimed($s) => $body,
        }
    };
}

/// As [`slots!`], mutably.
macro_rules! slots_mut {
    ($dest:expr, $s:ident => $body:expr) => {
        match $dest.slots_mut() {
            SlotsMut::Many($s) => $body,
            SlotsMut::ManyTimed($s) => $body,
            SlotsMut::Paths($s) => $body,
            SlotsMut::PathsTimed($s) => $body,
        }
    };
}

/// How many of the candidates for a destination are known to stand in their order, the best first:
/// the second is the best of those but the first, and the third of those but the first two. So when
/// the first goes the next one is the best, whatever MEDs there are, and has been chosen already.
/// A place that there is no candidate for counts as known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Ranked {
    /// The best alone.
    First,
    /// The one that takes its place as well.
    Second,
    /// And the one that takes the place of that.
    Third,
}

/// A route that would be the best one without some of the peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Other {
    /// It is not known which.
    Unknown,
    /// No other peer has a candidate.
    Nobody,
    /// The candidate there.
    At(usize),
}

/// Where a destination with Path Identifiers has the best of the candidates that are not from the
/// peer of the first, and then the best of those that are from neither of these two peers. A peer
/// that goes takes all of its paths along, so that the next ones in their order ([`Ranked`])
/// may well go with it. For a destination without, the order says that already.
///
/// An octet, as there is one for each destination: four bits for each, with the place, which is
/// never the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Others(u8);

impl Others {
    const UNKNOWN: Others = Others(0);
    const NOBODY: Others = Others(0xff);

    fn new(both: [Other; 2]) -> Others {
        let [next, after] = both.map(|o| match o {
            Other::Unknown => 0,
            Other::Nobody => 0xf,
            // invariant: `DestMut::set_others` has it stand among the first five.
            Other::At(i) => u8::try_from(i).unwrap(),
        });
        Others(next << 4 | after)
    }

    fn get(self) -> [Other; 2] {
        [self.0 >> 4, self.0 & 0xf].map(|n| match n {
            0 => Other::Unknown,
            0xf => Other::Nobody,
            i => Other::At(usize::from(i)),
        })
    }
}

/// Which routes take the place of the best one with a Path Identifier once its peer is gone, by
/// what tells them apart.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Turn {
    next: (PeerId, u32),
    /// The one after that.
    after: After,
}

#[derive(Clone, Copy, Debug)]
enum After {
    Unknown,
    Nobody,
    Route(PeerId, u32),
}

/// Several routes to a destination, or one with a Path Identifier. What a peer that goes asks of
/// a million destinations is to be asked here, and not where the routes are.
#[derive(Debug)]
pub(crate) struct Several {
    /// The routes, in the [`Slab`] for what they are held as.
    slice: Slice,
    /// The peer of the first.
    first: PeerId,
    /// How many of the candidates are in their place.
    ranked: Ranked,
    /// Which are the best of other peers, where there are Path Identifiers.
    others: Others,
}

/// Every route to one destination: the candidates first, the best of them
/// first of all (Phase 2 moves it there), then the routes held for their
/// validation state or their next hop (see [`Held`]). One route is held
/// inline; more are in the [`Slabs`] of the table.
///
/// A route is told apart by its peer and its Path Identifier (RFC 7911
/// §2: "the combination of the address prefix and the Path Identifier").
/// A peer without ADD-PATH has one route per destination, with identifier
/// zero, and its destinations are `One` or `Many`. Only when a
/// peer sends a route with an identifier other than zero does the
/// destination become `Paths`, which holds each route beside its
/// identifier; it goes back to the plain form once every identifier is
/// zero again.
///
/// While it is kept when each route last changed, `Many` and `Paths` have it beside each route,
/// where it goes wherever the route does; `One` has room for it in any case.
///
/// Only a [`Table`] has any, and hands out a [`Dest`] or a [`DestMut`], which knows where the
/// routes are.
#[derive(Debug, Default)]
pub(crate) enum Destination {
    /// No route, while the destination is being removed.
    #[default]
    Empty,
    /// One route, the common case.
    One(Timed<Packed>),
    /// Two routes or more.
    Many(Several),
    /// The same, with when each last changed.
    ManyTimed(Several),
    /// Routes with Path Identifiers, at least one of them not zero.
    Paths(Several),
    /// The same, with when each last changed.
    PathsTimed(Several),
}

// There is one for each destination.
const _: () = assert!(size_of::<Destination>() == 16);

impl Destination {
    fn several(&self) -> Option<&Several> {
        match self {
            Destination::Empty | Destination::One(_) => None,
            Destination::Many(s)
            | Destination::ManyTimed(s)
            | Destination::Paths(s)
            | Destination::PathsTimed(s) => Some(s),
        }
    }

    fn several_mut(&mut self) -> Option<&mut Several> {
        match self {
            Destination::Empty | Destination::One(_) => None,
            Destination::Many(s)
            | Destination::ManyTimed(s)
            | Destination::Paths(s)
            | Destination::PathsTimed(s) => Some(s),
        }
    }

    /// The peer of the first route, the best if any is a candidate: without a
    /// look at the routes of a destination that has several.
    ///
    /// Time: O(1).
    pub(crate) fn first_peer(&self) -> PeerId {
        match self {
            Destination::One(r) => r.of.peer(),
            _ => self.several().map_or(NOBODY, |s| s.first),
        }
    }

    /// Whether it has routes with Path Identifiers.
    fn has_paths(&self) -> bool {
        matches!(self, Destination::Paths(_) | Destination::PathsTimed(_))
    }

    /// As [`Dest::others`]. Nobody where the order says it.
    fn others(&self) -> Others {
        match self {
            Destination::Paths(s) | Destination::PathsTimed(s) => s.others,
            _ => Others::NOBODY,
        }
    }

    /// As [`DestMut::ranked`].
    fn ranked(&self) -> Ranked {
        self.several().map_or(Ranked::Third, |s| s.ranked)
    }
}

/// The routes of the destinations of one table that have several.
#[derive(Debug, Default)]
pub(crate) struct Slabs {
    many: Slab<Packed>,
    many_timed: Slab<Timed<Packed>>,
    paths: Slab<PathRoute>,
    paths_timed: Slab<Timed<PathRoute>>,
}

impl Slabs {
    /// As [`Slab::begin_to_tidy`], for each.
    fn begin_to_tidy(&mut self) {
        self.many.begin_to_tidy();
        self.many_timed.begin_to_tidy();
        self.paths.begin_to_tidy();
        self.paths_timed.begin_to_tidy();
    }

    /// As [`Slab::end_to_tidy`], for each.
    fn end_to_tidy(&mut self) {
        self.many.end_to_tidy();
        self.many_timed.end_to_tidy();
        self.paths.end_to_tidy();
        self.paths_timed.end_to_tidy();
    }

    /// As [`Slab::tidy`], for the routes of `of`.
    fn tidy(&mut self, of: &mut Destination) {
        match of {
            Destination::Empty | Destination::One(_) => {}
            Destination::Many(s) => self.many.tidy(&mut s.slice),
            Destination::ManyTimed(s) => self.many_timed.tidy(&mut s.slice),
            Destination::Paths(s) => self.paths.tidy(&mut s.slice),
            Destination::PathsTimed(s) => self.paths_timed.tidy(&mut s.slice),
        }
    }

    /// Octets of the routes, and of all there is room for.
    fn octets(&self) -> (usize, usize) {
        let all = [
            self.many.octets(),
            self.many_timed.octets(),
            self.paths.octets(),
            self.paths_timed.octets(),
        ];
        all.iter()
            .fold((0, 0), |(a, b), (used, held)| (a + used, b + held))
    }
}

/// The routes of a destination, in the form it has them in.
enum Slots<'a> {
    Many(&'a [Packed]),
    ManyTimed(&'a [Timed<Packed>]),
    Paths(&'a [PathRoute]),
    PathsTimed(&'a [Timed<PathRoute>]),
}

/// The same, mutably.
enum SlotsMut<'a> {
    Many(&'a mut [Packed]),
    ManyTimed(&'a mut [Timed<Packed>]),
    Paths(&'a mut [PathRoute]),
    PathsTimed(&'a mut [Timed<PathRoute>]),
}

/// A route with its Path Identifier and when it last changed, as it goes from one form of a
/// destination to another.
type Whole = (Packed, u32, u32);

/// The peer of the first of `routes`; [`NOBODY`] if there is none.
fn first_of<M: Member>(routes: &[M]) -> PeerId {
    routes.first().map_or(NOBODY, |r| r.route().peer())
}

/// No peer's slot.
const NOBODY: PeerId = PeerId(u16::MAX);

/// A destination of a [`Table`], to look at.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Dest<'a> {
    of: &'a Destination,
    slabs: &'a Slabs,
}

impl<'a> Dest<'a> {
    fn slots(self) -> Slots<'a> {
        match self.of {
            Destination::Empty => Slots::Many(&[]),
            Destination::One(r) => Slots::ManyTimed(std::slice::from_ref(r)),
            Destination::Many(s) => Slots::Many(self.slabs.many.get(&s.slice)),
            Destination::ManyTimed(s) => Slots::ManyTimed(self.slabs.many_timed.get(&s.slice)),
            Destination::Paths(s) => Slots::Paths(self.slabs.paths.get(&s.slice)),
            Destination::PathsTimed(s) => Slots::PathsTimed(self.slabs.paths_timed.get(&s.slice)),
        }
    }

    /// How many routes the destination holds.
    ///
    /// Time: O(1).
    pub(crate) fn len(self) -> usize {
        slots!(self, s => s.len())
    }

    /// The `i`th route; the candidates come first.
    ///
    /// Time: O(1).
    pub(crate) fn route(self, i: usize) -> &'a Packed {
        slots!(self, s => s[i].route())
    }

    /// The Path Identifier of the `i`th route; zero if its peer sent none.
    ///
    /// Time: O(1).
    pub(crate) fn id(self, i: usize) -> u32 {
        slots!(self, s => s[i].id())
    }

    /// Every route with its Path Identifier, candidates first.
    ///
    /// Time: O(1), and each route O(1).
    pub(crate) fn iter(self) -> impl Iterator<Item = (&'a Packed, u32)> + use<'a> {
        fn at<M: Member>(all: &[M], i: usize) -> Option<(&Packed, u32)> {
            all.get(i).map(|r| (r.route(), r.id()))
        }
        let slots = self.slots();
        (0..).map_while(move |i| match &slots {
            Slots::Many(s) => at(s, i),
            Slots::ManyTimed(s) => at(s, i),
            Slots::Paths(s) => at(s, i),
            Slots::PathsTimed(s) => at(s, i),
        })
    }

    /// The best route, if any: the first, unless that is held, which only
    /// happens when every route is.
    ///
    /// Time: O(1).
    pub(crate) fn best(self) -> Option<&'a Packed> {
        // One match, as `routes().first()` was before identifiers: this is
        // called for every route that comes and goes.
        slots!(self, s => s.first().map(Member::route)).filter(|r| !r.is_held())
    }

    /// Fetch the routes from main memory, but for those of a destination with very many.
    ///
    /// Time: O(1).
    pub(crate) fn fetch(self) {
        slots!(self, s => for some in s.chunks(s.first().map_or(1, |r| 64 / size_of_val(r))).take(4) {
            bgpfc_sys::fetch(some);
        });
    }

    /// The two routes that come first: a new one is compared with those.
    ///
    /// Time: O(1).
    pub(crate) fn foremost(self) -> [Option<&'a Packed>; 2] {
        slots!(self, s => [0, 1].map(|i| s.get(i).map(Member::route)))
    }

    /// How many of the routes are candidates; they come first.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn candidates(self) -> usize {
        slots!(self, s => s.partition_point(|r| !r.route().is_held()))
    }

    /// Time: O(1).
    pub(crate) fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// The candidate at `i`, with its Path Identifier.
    ///
    /// Time: O(1).
    pub(crate) fn candidate(self, i: usize) -> Option<(&'a Packed, u32)> {
        slots!(self, s => s.get(i).map(|r| (r.route(), r.id())))
    }

    /// Whether a route here, but the one at `except`, has next hop `addr`.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn has_next_hop(self, pool: &AttrPool, to: Target, except: Option<usize>) -> bool {
        let hint = Hint::through(to.addr);
        slots!(self, s => s
        .iter()
        .enumerate()
        .any(|(i, r)| Some(i) != except && pool.uses(r.route(), to, hint)))
    }

    /// Whether a route here has the next hop of `other`.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn shares_next_hop(self, pool: &AttrPool, other: &Packed) -> bool {
        slots!(self, s => s.iter().any(|r| pool.same_hop(r.route(), other)))
    }

    /// Something of its routes, to have them at hand
    /// ([`PrefixMap::retain_with`]).
    ///
    /// Time: O(1).
    pub(crate) fn glance(self) -> u32 {
        slots!(self, s => s.first().map_or(0, |r| r.id() + u32::from(r.route().has_med())))
    }

    /// The index of the route `peer` sent with Path Identifier `id` (zero
    /// for a peer that sends none).
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position(self, peer: PeerId, id: u32) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| r.route().peer() == peer && r.id() == id))
    }

    /// The identifiers of the routes `peer` sent.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn ids_of(self, peer: PeerId) -> Vec<u32> {
        slots!(self, s => s.iter().filter(|r| r.route().peer() == peer).map(Member::id).collect())
    }

    /// The index of a route `peer` sent, whichever its identifier.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position_of_peer(self, peer: PeerId) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| r.route().peer() == peer))
    }

    /// How many routes `peer` sent.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn routes_of(self, peer: PeerId) -> usize {
        slots!(self, s => s.iter().filter(|r| r.route().peer() == peer).count())
    }

    /// The index of a stale route `peer` sent (RFC 4724 §4.2), whichever
    /// its identifier.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position_stale(self, peer: PeerId) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| {
            let r = r.route();
            r.is_stale() && r.peer() == peer
        }))
    }

    /// When the route at `i` last changed, zero if that is not kept.
    ///
    /// Time: O(1).
    pub(crate) fn at(self, i: usize) -> u32 {
        slots!(self, s => s[i].time())
    }

    /// Whether there is room for when each route last changed.
    fn is_timed(self) -> bool {
        match self.of {
            Destination::One(r) => r.at != 0,
            _ => matches!(
                self.of,
                Destination::ManyTimed(_) | Destination::PathsTimed(_)
            ),
        }
    }

    /// The peer of the first route ([`Destination::first_peer`]).
    ///
    /// Time: O(1).
    pub(crate) fn first_peer(self) -> PeerId {
        self.of.first_peer()
    }

    /// How many of the candidates are known to be in their place.
    ///
    /// Time: O(1).
    pub(crate) fn ranked(self) -> Ranked {
        self.of.ranked()
    }

    /// Where there are Path Identifiers, the best route without the peer of the first, and the
    /// best without the peers of these two.
    ///
    /// Time: O(1).
    pub(crate) fn others(self) -> [Other; 2] {
        self.of.others().get()
    }

    /// Whether it has routes with Path Identifiers.
    ///
    /// Time: O(1).
    pub(crate) fn has_paths(self) -> bool {
        self.of.has_paths()
    }

    /// Whether the second or the third candidate is still to be found, or that of another peer.
    ///
    /// Time: O(1).
    pub(crate) fn lacks_order(self) -> bool {
        self.ranked() < Ranked::Third || self.others().contains(&Other::Unknown)
    }

    /// The routes that take the place of the first one when all of its peer go, if there are Path
    /// Identifiers and it is known.
    ///
    /// Time: O(1).
    pub(crate) fn turn(self) -> Option<Turn> {
        let [Other::At(next), after] = self.others() else {
            return None;
        };
        let key = |i: usize| (self.route(i).peer(), self.id(i));
        Some(Turn {
            next: key(next),
            after: match after {
                Other::Unknown => After::Unknown,
                Other::Nobody => After::Nobody,
                Other::At(i) => {
                    let (peer, id) = key(i);
                    After::Route(peer, id)
                }
            },
        })
    }

    /// What [`Dest::ranked`] is without the route at `i`, if the first of the others is the best of
    /// them then. `meds` is whether a MED may make a difference here.
    ///
    /// Time: O(log k), k the routes to the destination.
    pub(crate) fn ranked_without(self, i: usize, meds: bool) -> Ranked {
        let now = self.ranked();
        if self.route(i).is_held() {
            return now;
        }
        let known = match i {
            // Those behind it move up, and each is still the best of what is behind the ones
            // before it.
            0 | 1 if now == Ranked::Third => Ranked::Second,
            0 | 1 => Ranked::First,
            // One further back that goes may have held another back, by its MED alone.
            _ if meds => Ranked::First,
            2 => now.min(Ranked::Second),
            _ => now,
        };
        match self.candidates() - 1 {
            0 | 1 => Ranked::Third,
            // The last one is in its place if the others are.
            2 if known == Ranked::Second => Ranked::Third,
            _ => known,
        }
    }

    /// Heap octets it has beyond the destination itself, with room that is empty.
    ///
    /// Time: O(1).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(self) -> usize {
        match self.of {
            Destination::Empty | Destination::One(_) => 0,
            _ => {
                let room = self.of.several().map_or(0, |s| s.slice.room());
                room * slots!(self, s => s.first().map_or(0, size_of_val))
            }
        }
    }
}

/// A destination of a [`Table`], to change.
#[derive(Debug)]
pub(crate) struct DestMut<'a> {
    of: &'a mut Destination,
    slabs: &'a mut Slabs,
}

/// What a [`DestMut`] answers as a [`Dest`] does.
macro_rules! as_dest {
    ($($name:ident($($arg:ident: $of:ty),*) -> $out:ty;)*) => {
        $(
            /// As the one of [`Dest`].
            ///
            /// Time: as there.
            pub(crate) fn $name(&self $(, $arg: $of)*) -> $out {
                self.view().$name($($arg),*)
            }
        )*
    };
}

impl DestMut<'_> {
    as_dest! {
        len() -> usize;
        is_empty() -> bool;
        route(i: usize) -> &Packed;
        id(i: usize) -> u32;
        iter() -> impl Iterator<Item = (&Packed, u32)>;
        candidate(i: usize) -> Option<(&Packed, u32)>;
        candidates() -> usize;
        has_next_hop(pool: &AttrPool, to: Target, except: Option<usize>) -> bool;
        shares_next_hop(pool: &AttrPool, other: &Packed) -> bool;
        position(peer: PeerId, id: u32) -> Option<usize>;
        position_of_peer(peer: PeerId) -> Option<usize>;
        position_stale(peer: PeerId) -> Option<usize>;
        routes_of(peer: PeerId) -> usize;
        first_peer() -> PeerId;
        ranked() -> Ranked;
        others() -> [Other; 2];
        has_paths() -> bool;
        ranked_without(i: usize, meds: bool) -> Ranked;
    }

    /// The same, to look at.
    ///
    /// Time: O(1).
    pub(crate) fn view(&self) -> Dest<'_> {
        Dest {
            of: self.of,
            slabs: self.slabs,
        }
    }

    fn slots_mut(&mut self) -> SlotsMut<'_> {
        let slabs = &mut *self.slabs;
        match self.of {
            Destination::Empty => SlotsMut::Many(&mut []),
            Destination::One(r) => SlotsMut::ManyTimed(std::slice::from_mut(r)),
            Destination::Many(s) => SlotsMut::Many(slabs.many.get_mut(&s.slice)),
            Destination::ManyTimed(s) => SlotsMut::ManyTimed(slabs.many_timed.get_mut(&s.slice)),
            Destination::Paths(s) => SlotsMut::Paths(slabs.paths.get_mut(&s.slice)),
            Destination::PathsTimed(s) => SlotsMut::PathsTimed(slabs.paths_timed.get_mut(&s.slice)),
        }
    }

    /// The `i`th route, mutably.
    ///
    /// Time: O(1).
    pub(crate) fn route_mut(&mut self, i: usize) -> &mut Packed {
        slots_mut!(self, s => s[i].route_mut())
    }

    /// Mark every route `peer` sent as stale, or no longer stale. How many
    /// there were.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn set_stale(&mut self, peer: PeerId, stale: bool) -> usize {
        slots_mut!(self, s => s.iter_mut().filter(|r| r.route().peer() == peer).map(|r| r.route_mut().set_stale(stale)).count())
    }

    /// Have the routes `all`, in the form for what is known of them: with room for when each
    /// last changed if `timed`. What it had is given back.
    ///
    /// Everything that changes the form comes through here.
    fn set(&mut self, mut all: Vec<Whole>, known: (Ranked, Others), timed: bool) {
        fn put<M: Member>(
            slab: &mut Slab<M>,
            all: Vec<Whole>,
            (ranked, others): (Ranked, Others),
        ) -> Several {
            Several {
                first: all.first().map_or(NOBODY, |(r, ..)| r.peer()),
                slice: slab.put(
                    all.len(),
                    all.into_iter().map(|(route, id, at)| M::new(route, id, at)),
                ),
                ranked,
                others,
            }
        }
        // One alone has none behind it.
        let known = match all.len() {
            1 => (Ranked::Third, Others::NOBODY),
            _ => known,
        };
        self.clear();
        let plain = all.iter().all(|(_, id, _)| *id == 0);
        *self.of = if plain && all.len() < 2 {
            all.pop().map_or(Destination::Empty, |(route, id, at)| {
                Destination::One(Timed::new(route, id, at))
            })
        } else {
            match (plain, timed) {
                (true, false) => Destination::Many(put(&mut self.slabs.many, all, known)),
                (true, true) => Destination::ManyTimed(put(&mut self.slabs.many_timed, all, known)),
                (false, false) => Destination::Paths(put(&mut self.slabs.paths, all, known)),
                (false, true) => {
                    let slab = &mut self.slabs.paths_timed;
                    Destination::PathsTimed(put(slab, all, known))
                }
            }
        };
    }

    /// Have no route, and give back the room for those there are.
    fn clear(&mut self) {
        match mem::take(self.of) {
            Destination::Empty | Destination::One(_) => {}
            Destination::Many(s) => self.slabs.many.free(s.slice),
            Destination::ManyTimed(s) => self.slabs.many_timed.free(s.slice),
            Destination::Paths(s) => self.slabs.paths.free(s.slice),
            Destination::PathsTimed(s) => self.slabs.paths_timed.free(s.slice),
        }
    }

    /// The routes, whatever form they are in, taken out.
    fn take_all(&mut self) -> Vec<Whole> {
        let all = slots_mut!(self, s => s
        .iter_mut()
        .map(|r| {
            let (id, at) = (r.id(), r.time());
            (mem::replace(r.route_mut(), Packed::NOTHING), id, at)
        })
        .collect());
        self.clear();
        all
    }

    /// The route at `i` last changed at `at`.
    ///
    /// Time: O(1), and O(k) the first time, k the routes to the destination.
    pub(crate) fn set_at(&mut self, i: usize, at: u32) {
        if matches!(self.of, Destination::Many(_) | Destination::Paths(_)) {
            let known = (self.ranked(), self.of.others());
            let all = self.take_all();
            self.set(all, known, true);
        }
        slots_mut!(self, s => s[i].set_at(at));
    }

    /// Keep no longer when its routes last changed.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn forget_times(&mut self) {
        if self.view().is_timed() {
            let known = (self.ranked(), self.of.others());
            let mut all = self.take_all();
            for (.., at) in &mut all {
                *at = 0;
            }
            self.set(all, known, false);
        }
    }

    /// Add a route from a peer that has none here yet with this
    /// identifier: a candidate after the other candidates, a held route at
    /// the end.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn push(&mut self, route: Packed, id: u32) {
        self.push_whole((route, id, 0));
    }

    /// [`DestMut::push`] of a route with when it last changed.
    ///
    /// Time: O(k), k the routes to the destination.
    fn push_whole(&mut self, new: Whole) {
        fn insert<M: Member>(slab: &mut Slab<M>, s: &mut Several, i: usize, new: Whole) {
            let (route, id, at) = new;
            if i == 0 {
                (s.first, s.ranked) = (route.peer(), Ranked::First);
            }
            s.others = Others::UNKNOWN;
            slab.insert(&mut s.slice, i, M::new(route, id, at));
        }
        let i = if new.0.is_held() {
            self.len()
        } else {
            self.candidates()
        };
        let (plain, timed) = (new.1 == 0, new.2 != 0);
        let slabs = &mut *self.slabs;
        match self.of {
            Destination::Many(s) if plain && !timed => insert(&mut slabs.many, s, i, new),
            Destination::ManyTimed(s) if plain => insert(&mut slabs.many_timed, s, i, new),
            Destination::Paths(s) if !timed => insert(&mut slabs.paths, s, i, new),
            Destination::PathsTimed(s) => insert(&mut slabs.paths_timed, s, i, new),
            Destination::One(first) if plain && !timed && first.at == 0 => {
                let first = mem::replace(&mut first.of, Packed::NOTHING);
                let mut two = [first, new.0];
                if i == 0 {
                    two.reverse();
                }
                *self.of = Destination::Many(Several {
                    first: two[0].peer(),
                    slice: slabs.many.put(2, two),
                    // Behind the first it is the one other, so the best of them.
                    ranked: if i > 0 { Ranked::Third } else { Ranked::First },
                    others: Others::UNKNOWN,
                });
            }
            // What it has no room for.
            _ => {
                let timed = timed || self.view().is_timed();
                let ranked = if i > 0 { self.ranked() } else { Ranked::First };
                let mut all = self.take_all();
                all.reserve_exact(1);
                all.insert(i, new);
                self.set(all, (ranked, Others::UNKNOWN), timed);
            }
        }
    }

    /// Remove the route at `i`, keeping the order of the others.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn remove(&mut self, i: usize) -> Packed {
        let meds = (self.iter().enumerate()).any(|(j, (r, _))| j != i && r.has_med());
        self.remove_where(i, meds)
    }

    /// [`DestMut::remove`] where it is known whether a MED may make a
    /// difference here, `meds`.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn remove_where(&mut self, i: usize, meds: bool) -> Packed {
        /// Take one out of three or more.
        fn remove<M: Member>(slab: &mut Slab<M>, s: &mut Several, i: usize) -> Packed {
            let gone = slab.remove(&mut s.slice, i);
            s.first = first_of(slab.get(&s.slice));
            gone.into_route()
        }
        let ranked = self.ranked_without(i, meds);
        let slabs = &mut *self.slabs;
        match self.of {
            Destination::Many(s) if s.slice.len() > 2 => {
                s.ranked = ranked;
                remove(&mut slabs.many, s, i)
            }
            Destination::ManyTimed(s) if s.slice.len() > 2 => {
                s.ranked = ranked;
                remove(&mut slabs.many_timed, s, i)
            }
            Destination::Many(s) => {
                let two = slabs.many.get_mut(&s.slice);
                let [gone, last] = [i, 1 - i].map(|i| mem::replace(&mut two[i], Packed::NOTHING));
                self.clear();
                *self.of = Destination::One(Timed::new(last, 0, 0));
                gone
            }
            // It may be that none of the others has a Path Identifier.
            _ => {
                let timed = self.view().is_timed();
                let mut all = self.take_all();
                let gone = all.remove(i).0;
                self.set(all, (ranked, Others::UNKNOWN), timed);
                gone
            }
        }
    }

    /// Replace the route at `i` with `route` of the same peer and
    /// identifier, moving it between the candidates and the held routes
    /// when it changes kind. The route it replaces.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn replace(&mut self, i: usize, route: Packed) -> Packed {
        if self.route(i).is_held() == route.is_held() {
            self.forget_others();
            // Those before it are in their place still, and so is the last of three.
            if i < 2 && !route.is_held() {
                self.set_ranked(Ranked::First);
            } else if i == 2 && self.candidates() > 3 {
                self.set_ranked(self.ranked().min(Ranked::Second));
            }
            return mem::replace(self.route_mut(i), route);
        }
        let (id, at) = (self.id(i), self.view().at(i));
        let old = self.remove(i);
        self.push_whole((route, id, at));
        old
    }

    /// Put the candidate at `i` first, as the best.
    ///
    /// Time: O(1).
    pub(crate) fn promote(&mut self, i: usize) {
        slots_mut!(self, s => s.swap(0, i));
        self.refresh_first();
        self.forget_others();
    }

    /// Put the candidate at `i`, which beats the best, before it: that is now the
    /// second, and the second the third.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn overtake(&mut self, i: usize) {
        slots_mut!(self, s => s[..=i].rotate_right(1));
        self.refresh_first();
        self.forget_others();
        self.has_second();
    }

    /// Put the candidate at `i` second, as the best but for the first. The one that was second
    /// is now the third.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn rank_second(&mut self, i: usize) {
        slots_mut!(self, s => s[1..=i].rotate_right(1));
        self.forget_others();
        self.has_second();
    }

    /// Another candidate than before is the second, and what was second is behind it.
    fn has_second(&mut self) {
        let is_third_known = self.ranked() > Ranked::First || self.candidates() < 3;
        self.set_ranked(if is_third_known {
            Ranked::Third
        } else {
            Ranked::Second
        });
    }

    /// Put the candidate at `i` third, as the best but for the first two, which are in their
    /// place.
    ///
    /// Time: O(1).
    pub(crate) fn rank_third(&mut self, i: usize) {
        slots_mut!(self, s => s.swap(2, i));
        self.forget_others();
        self.set_ranked(Ranked::Third);
    }

    /// The best is known of the candidates that are not from the peer of the first, and of those
    /// from neither of these peers. Both are moved to the front, behind the three that stand there
    /// by their order.
    ///
    /// Time: O(1).
    pub(crate) fn set_others(&mut self, [next, after]: [Other; 2]) {
        const BEHIND: usize = Ranked::Third as usize + 1;
        let mut to = BEHIND;
        let mut place = |o: Other| match o {
            Other::At(i) if i >= to => {
                slots_mut!(self, s => s.swap(to, i));
                to += 1;
                Other::At(to - 1)
            }
            o => o,
        };
        // What stood where the first one goes to is where that was.
        let after = match (next, after) {
            (Other::At(i), Other::At(BEHIND)) if i > BEHIND => Other::At(i),
            (_, after) => after,
        };
        let both = [place(next), place(after)];
        if let Destination::Paths(s) | Destination::PathsTimed(s) = self.of {
            s.others = Others::new(both);
        }
    }

    /// The peer of the first route is gone with all of its routes, and `turn` is what
    /// [`Dest::turn`] was before.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn take_turn(&mut self, turn: Turn) {
        // invariant: only routes of the peer that is gone were removed.
        let i = self.position(turn.next.0, turn.next.1).unwrap();
        self.promote(i);
        self.forget_order();
        let next = match turn.after {
            After::Unknown => return,
            After::Nobody => return self.set_others([Other::Nobody; 2]),
            // invariant: as above.
            After::Route(peer, id) => self.position(peer, id).unwrap(),
        };
        self.set_others([Other::At(next), Other::Unknown]);
    }

    /// The best is still the first, and no more is known.
    ///
    /// Time: O(1).
    pub(crate) fn forget_order(&mut self) {
        self.set_ranked(Ranked::First);
        self.forget_others();
    }

    fn forget_others(&mut self) {
        if let Some(s) = self.of.several_mut()
            && s.slice.len() > 1
        {
            s.others = Others::UNKNOWN;
        }
    }

    /// Say how many of the candidates are in their place.
    ///
    /// Time: O(1).
    pub(crate) fn set_ranked(&mut self, now: Ranked) {
        if let Some(s) = self.of.several_mut() {
            // One alone, with a Path Identifier, has none behind it.
            let is_alone = s.slice.len() < 2;
            s.ranked = if is_alone { Ranked::Third } else { now };
        }
    }

    fn refresh_first(&mut self) {
        let first = slots!(self.view(), s => first_of(s));
        if let Some(s) = self.of.several_mut() {
            s.first = first;
        }
    }

    /// Put the candidates before the held routes, keeping the order within
    /// each.
    ///
    /// Time: O(k log k), k the routes to the destination, for a change of
    /// policy or validation.
    pub(crate) fn sort_candidates_first(&mut self) {
        slots_mut!(self, s => s.sort_by_key(|r| r.route().is_held()));
        self.refresh_first();
        self.forget_order();
    }
}

/// One family's destinations, and the routes of those with several.
///
/// It alone gives out destinations, each together with where its routes are, and takes them
/// back: a destination goes through [`Half::remove`] or [`Table::retain_with`], which see to it
/// that its room does too. A debug build counts at the end that none was forgotten.
#[derive(Debug, Default)]
pub(crate) struct Table {
    all: PrefixMap<Destination>,
    slabs: Slabs,
    /// How far the table is with giving back room between routes, while it does
    /// ([`Table::tidy`]).
    tidied: Option<usize>,
}

/// The destinations of a [`Table`] with one kind of key.
pub(crate) struct Half<'a, K> {
    map: &'a mut Map<K, Destination>,
    slabs: &'a mut Slabs,
}

/// Some destinations of a [`Table`], next to each other in it.
#[derive(Clone, Copy)]
pub(crate) struct Group<'a> {
    all: &'a [Destination],
    slabs: &'a Slabs,
}

impl<'a> Group<'a> {
    /// Time: O(1), and each O(1).
    pub(crate) fn iter(self) -> impl Iterator<Item = Dest<'a>> {
        (self.all.iter()).map(move |of| Dest {
            of,
            slabs: self.slabs,
        })
    }
}

impl<K: Key> Half<'_, K> {
    /// Time: O(1).
    pub(crate) fn get_mut(&mut self, key: K) -> Option<DestMut<'_>> {
        let of = self.map.get_mut(key)?;
        Some(DestMut {
            of,
            slabs: self.slabs,
        })
    }

    /// Put in a destination that is not there, of one route, which `id` is the Path Identifier
    /// of.
    ///
    /// Time: O(log n) amortized.
    pub(crate) fn insert_new(&mut self, key: K, route: Packed, id: u32) {
        let mut of = Destination::Empty;
        DestMut {
            of: &mut of,
            slabs: self.slabs,
        }
        .push(route, id);
        self.map.insert_new(key, of);
    }

    /// Time: O(log n) amortized.
    pub(crate) fn remove(&mut self, key: K) {
        if let Some(mut of) = self.map.remove(key) {
            DestMut {
                of: &mut of,
                slabs: self.slabs,
            }
            .clear();
        }
    }

    /// Give `visit` every destination, in order.
    ///
    /// Time: O(n).
    pub(crate) fn visit(&mut self, mut visit: impl FnMut(K, &mut DestMut<'_>)) {
        let slabs = &mut *self.slabs;
        self.map.visit(|k, of| visit(k, &mut DestMut { of, slabs }));
    }

    /// Give `visit` those within `range`, in order.
    ///
    /// Time: O(log n), and each O(1).
    pub(crate) fn visit_range(
        &mut self,
        range: &RangeInclusive<K>,
        mut visit: impl FnMut(K, &mut DestMut<'_>),
    ) {
        let slabs = &mut *self.slabs;
        (self.map).visit_range(range, |k, of| visit(k, &mut DestMut { of, slabs }));
    }
}

impl Table {
    /// So many octets of pages are not worth a look.
    const TIDY: usize = 1 << 18;

    /// How many places of the table [`Table::tidy`] looks at in one go: some 70 destinations.
    const AT_ONCE: usize = 4;

    /// The IPv4 prefixes.
    ///
    /// Time: O(1).
    pub(crate) fn v4(&mut self) -> Half<'_, Ipv4Key> {
        Half {
            map: &mut self.all.v4,
            slabs: &mut self.slabs,
        }
    }

    /// The others.
    ///
    /// Time: O(1).
    pub(crate) fn v6(&mut self) -> Half<'_, Prefix> {
        Half {
            map: &mut self.all.v6,
            slabs: &mut self.slabs,
        }
    }

    /// How many destinations there are, IPv4 prefixes and others.
    ///
    /// Time: O(1).
    pub(crate) fn lens(&self) -> (usize, usize) {
        (self.all.v4.len(), self.all.v6.len())
    }

    /// Time: O(1).
    #[cfg(feature = "profiling")]
    pub(crate) fn len(&self) -> usize {
        self.all.len()
    }

    /// Time: O(1).
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// Time: O(1).
    pub(crate) fn get(&self, prefix: Prefix) -> Option<Dest<'_>> {
        self.all.get(prefix).map(|of| self.dest(of))
    }

    /// Time: O(1).
    pub(crate) fn get_mut(&mut self, prefix: Prefix) -> Option<DestMut<'_>> {
        let of = self.all.get_mut(prefix)?;
        Some(DestMut {
            of,
            slabs: &mut self.slabs,
        })
    }

    fn dest<'a>(&'a self, of: &'a Destination) -> Dest<'a> {
        Dest {
            of,
            slabs: &self.slabs,
        }
    }

    /// Time: O(log n).
    pub(crate) fn remove(&mut self, prefix: Prefix) {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4().remove(k),
            None => self.v6().remove(prefix),
        }
    }

    /// As [`PrefixMap::fetch`].
    ///
    /// Time: O(1).
    pub(crate) fn fetch(&self, prefixes: &[Prefix]) -> [Option<Dest<'_>>; GROUP] {
        (self.all.fetch(prefixes)).map(|of| of.map(|of| self.dest(of)))
    }

    /// Every destination, in prefix order (IPv4 sorts first).
    ///
    /// Time: O(log n), and each O(1).
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Prefix, Dest<'_>)> {
        self.after(None)
    }

    /// Those after `from` (all of them for `None`), in prefix order.
    ///
    /// Time: O(log n), and each O(1).
    pub(crate) fn after(&self, from: Option<Prefix>) -> impl Iterator<Item = (Prefix, Dest<'_>)> {
        self.all.after(from).map(|(p, of)| (p, self.dest(of)))
    }

    /// Every destination, in no order.
    ///
    /// Time: O(1), and each O(1).
    pub(crate) fn unordered(&self) -> impl Iterator<Item = (Prefix, Dest<'_>)> {
        self.all.unordered().map(|(p, of)| (p, self.dest(of)))
    }

    /// Every destination, mutably, in no order.
    ///
    /// Time: O(n), one pass.
    pub(crate) fn for_each_mut(&mut self, mut each: impl FnMut(&mut DestMut<'_>)) {
        let slabs = &mut self.slabs;
        self.all.for_each_mut(|of| each(&mut DestMut { of, slabs }));
    }

    /// Keep the destinations `keep` says to, asked in no order.
    ///
    /// Time: O(n), one pass, and O(m log m) for the m that go.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Prefix, &mut DestMut<'_>) -> bool) {
        let slabs = &mut self.slabs;
        self.all.retain(|prefix, of| {
            let mut dest = DestMut { of, slabs };
            let keeps = keep(prefix, &mut dest);
            if !keeps {
                dest.clear();
            }
            keeps
        });
        if self.is_untidy() {
            self.tidy_all();
        }
    }

    /// As [`PrefixMap::retain_with`].
    ///
    /// Time: as [`Table::retain`].
    pub(crate) fn retain_with<C: ?Sized>(
        &mut self,
        cx: &mut C,
        glance: impl Fn(&C, Group<'_>),
        mut keep: impl FnMut(&mut C, Prefix, &mut DestMut<'_>) -> bool,
    ) {
        self.all.retain_with(
            &mut (cx, &mut self.slabs),
            |(cx, slabs), all| glance(cx, Group { all, slabs }),
            |(cx, slabs), prefix, of| {
                let mut dest = DestMut { of, slabs };
                let keeps = keep(cx, prefix, &mut dest);
                if !keeps {
                    dest.clear();
                }
                keeps
            },
        );
        if self.is_untidy() {
            self.tidy_all();
        }
    }

    /// Whether routes that are gone, or that went to a longer slice with one more, have left much
    /// room between others: half of what those take.
    ///
    /// Time: O(1).
    fn is_untidy(&self) -> bool {
        let (used, held) = self.slabs.octets();
        held > Table::TIDY && held - used > used / 2
    }

    /// Something has changed: give back some of the room between routes, if there is much. All of
    /// it is given back some destinations at a time, so that nothing waits for that.
    ///
    /// Time: O(1), and O(p) when it begins and ends, p the pages of routes, which is once as
    /// many routes have come or gone as half of those there are.
    pub(crate) fn tidy(&mut self) {
        let from = match self.tidied {
            Some(from) => from,
            None if self.is_untidy() => {
                self.slabs.begin_to_tidy();
                0
            }
            None => return,
        };
        self.tidied = Some(from + Table::AT_ONCE);
        for place in from..from + Table::AT_ONCE {
            let Some(all) = self.all.place_mut(place) else {
                self.slabs.end_to_tidy();
                self.tidied = None;
                return;
            };
            for of in all {
                self.slabs.tidy(of);
            }
        }
    }

    /// [`Table::tidy`] for all destinations at once.
    ///
    /// Time: O(n).
    fn tidy_all(&mut self) {
        self.slabs.begin_to_tidy();
        self.all.for_each_mut(|of| self.slabs.tidy(of));
        self.slabs.end_to_tidy();
        self.tidied = None;
    }

    /// Every destination.
    ///
    /// Time: as [`Table::iter`].
    #[cfg(feature = "profiling")]
    pub(crate) fn values(&self) -> impl Iterator<Item = Dest<'_>> {
        self.all.values().map(|of| self.dest(of))
    }

    /// Add to `all` what it takes, about: a destination with one route has it in itself, and the
    /// routes of the others are in pages.
    ///
    /// Time: O(1).
    pub(crate) fn memory(&self, all: &mut MemoryUse) {
        self.all.memory(all);
        all.routes.octets += self.slabs.octets().1;
    }

    /// Heap octets, with what there is room for and no route has.
    ///
    /// Time: O(n).
    #[cfg(feature = "profiling")]
    pub(crate) fn heap_bytes(&self) -> usize {
        let (used, held) = self.slabs.octets();
        self.all.heap_bytes() + held - used
    }

    /// Whether every slice there is belongs to a destination.
    ///
    /// Time: O(n).
    #[cfg(any(test, debug_assertions))]
    fn is_whole(&self) -> bool {
        use std::collections::BTreeMap;
        let mut slices: [BTreeMap<usize, usize>; 4] = Default::default();
        for (_, of) in self.all.unordered() {
            let slab = match of {
                Destination::Empty | Destination::One(_) => continue,
                Destination::Many(_) => 0,
                Destination::ManyTimed(_) => 1,
                Destination::Paths(_) => 2,
                Destination::PathsTimed(_) => 3,
            };
            let room = of.several().map_or(0, |s| s.slice.room());
            *slices[slab].entry(room).or_default() += 1;
        }
        let Slabs {
            many,
            many_timed,
            paths,
            paths_timed,
        } = &self.slabs;
        slices
            == [
                many.lives().collect(),
                many_timed.lives().collect(),
                paths.lives().collect(),
                paths_timed.lives().collect(),
            ]
    }
}

/// Every test of a table counts at its end what no test of its own would look at.
#[cfg(debug_assertions)]
impl Drop for Table {
    fn drop(&mut self) {
        assert!(
            std::thread::panicking() || self.is_whole(),
            "invariant: every slice of routes belongs to a destination"
        );
    }
}

/// Values per address family. A session has one or two families, so a
/// short list searched in order costs less on every route than hashing.
#[derive(Debug)]
pub(crate) struct FamilyMap<T>(Vec<(AddressFamily, T)>);

impl<T> Default for FamilyMap<T> {
    fn default() -> Self {
        FamilyMap(Vec::new())
    }
}

impl<T> FamilyMap<T> {
    /// Time: O(f), f the families, a few.
    pub(crate) fn get(&self, family: AddressFamily) -> Option<&T> {
        self.0.iter().find(|(f, _)| *f == family).map(|(_, v)| v)
    }

    /// Time: O(f), f the families, a few.
    pub(crate) fn get_mut(&mut self, family: AddressFamily) -> Option<&mut T> {
        self.0
            .iter_mut()
            .find(|(f, _)| *f == family)
            .map(|(_, v)| v)
    }

    /// Time: O(f), f the families, a few.
    pub(crate) fn insert(&mut self, family: AddressFamily, value: T) {
        match self.get_mut(family) {
            Some(v) => *v = value,
            None => self.0.push((family, value)),
        }
    }

    /// Time: O(f), f the families, a few.
    pub(crate) fn remove(&mut self, family: AddressFamily) -> Option<T> {
        let i = self.0.iter().position(|(f, _)| *f == family)?;
        Some(self.0.swap_remove(i).1)
    }

    /// Time: O(1), and each entry O(1).
    pub(crate) fn iter(&self) -> impl Iterator<Item = (AddressFamily, &T)> {
        self.0.iter().map(|(f, v)| (*f, v))
    }

    /// Time: O(1).
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Time: O(1), and each entry O(1).
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (AddressFamily, &mut T)> {
        self.0.iter_mut().map(|(f, v)| (*f, v))
    }

    /// Time: O(1), and each entry O(1).
    pub(crate) fn values(&self) -> impl Iterator<Item = &T> {
        self.0.iter().map(|(_, v)| v)
    }

    /// Time: O(1), and each entry O(1).
    pub(crate) fn into_values(self) -> impl Iterator<Item = T> {
        self.0.into_iter().map(|(_, v)| v)
    }
}

impl<T: Default> FamilyMap<T> {
    /// Time: O(f), f the families, a few.
    pub(crate) fn or_default(&mut self, family: AddressFamily) -> &mut T {
        let i = if let Some(i) = self.0.iter().position(|(f, _)| *f == family) {
            i
        } else {
            self.0.push((family, T::default()));
            self.0.len() - 1
        };
        &mut self.0[i].1
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::net::Ipv4Addr;

    use bgpfc_wire::as_path::AsPath;
    use bgpfc_wire::attribute::Origin;
    use bgpfc_wire::mp::NextHop;
    use proptest::prelude::*;

    use super::*;
    use crate::attrs::PathAttrs;

    fn route(peer: u16) -> Route {
        Route {
            attrs: Arc::from(PathAttrs {
                signed: None,
                partial: bgpfc_wire::attribute::Partial::NONE,
                extra: None,
                nlri_rest: Box::default(),
                aigp: None,
                marks: crate::Marks::default(),
                origin: Origin::Igp,
                as_path: AsPath::empty(),
                next_hop: NextHop::Ipv4(Ipv4Addr::LOCALHOST),
                med: None,
                local_pref: None,
                atomic_aggregate: false,
                aggregator: None,
                communities: Box::default(),
                ext_communities: Box::default(),
                large_communities: Box::default(),
                unknown: Box::default(),
                otc: None,
                reflection: None,
            }),
            received: None,
            peer: PeerId(peer),
            verdicts: Verdicts::new(RovState::Disabled, AspaState::Disabled),
            held: None,
            stale: false,
        }
    }

    /// The route of `peer`, as tables hold it.
    fn kept(peer: u16) -> Packed {
        AttrPool::default().pack(&route(peer), None, false)
    }

    fn held(peer: u16) -> Packed {
        AttrPool::default().pack(
            &Route {
                held: Some(Held::Policy),
                ..route(peer)
            },
            None,
            false,
        )
    }

    /// A destination without a table.
    #[derive(Default)]
    struct Lone {
        of: Destination,
        slabs: Slabs,
    }

    impl Lone {
        fn it(&mut self) -> DestMut<'_> {
            DestMut {
                of: &mut self.of,
                slabs: &mut self.slabs,
            }
        }

        fn see(&self) -> Dest<'_> {
            Dest {
                of: &self.of,
                slabs: &self.slabs,
            }
        }
    }

    fn peers(d: &Lone) -> Vec<u16> {
        d.see().iter().map(|(r, _)| r.peer().0).collect()
    }

    fn ids(d: &Lone) -> Vec<(u16, u32)> {
        d.see().iter().map(|(r, id)| (r.peer().0, id)).collect()
    }

    #[test]
    fn verdicts_keep_both_states() {
        for rov in RovState::ALL {
            for aspa in AspaState::ALL {
                let v = Verdicts::new(rov, aspa);
                assert_eq!((v.rov(), v.aspa(), v.rov_set()), (rov, aspa, None));
                for set in RovState::ALL.into_iter().map(Some).chain([None]) {
                    let v = v.with_set(set);
                    assert_eq!((v.rov(), v.aspa(), v.rov_set()), (rov, aspa, set));
                }
            }
        }
    }

    #[test]
    fn one_route_inline_more_in_a_slice() {
        let mut d = Lone::default();
        assert!(d.see().is_empty());
        assert!(d.see().best().is_none());
        d.it().push(kept(1), 0);
        assert_matches!(d.of, Destination::One(_));
        d.it().push(kept(2), 0);
        d.it().push(kept(3), 0);
        assert_eq!(peers(&d), vec![1, 2, 3]);
        // With room for a fourth.
        assert_eq!(d.see().heap_bytes(), 32);
        assert_eq!(d.see().position(PeerId(3), 0), Some(2));
        assert_eq!(d.see().position(PeerId(9), 0), None);
        d.it().promote(2);
        assert_eq!(d.see().best().unwrap().peer(), PeerId(3));
        assert_eq!(d.it().remove(0).peer(), PeerId(3));
        assert_eq!(d.see().len(), 2);
        d.it().remove(0);
        assert_matches!(d.of, Destination::One(_), "back inline");
        d.it().remove(0);
        assert!(d.see().is_empty());
        d.it().push(kept(4), 0);
        assert_matches!(d.of, Destination::One(_));
    }

    #[test]
    fn any_number_of_routes_takes_their_octets() {
        // Whether they have Path Identifiers, whether their times are kept, and an octet
        // count of a slot.
        for (id, timed, octets) in [(0, false, 8), (0, true, 12), (7, false, 12), (7, true, 16)] {
            let mut d = Lone::default();
            let mut model = Vec::new();
            let check = |d: &Lone, model: &[u16], goes: bool| {
                let n = model.len();
                assert_eq!(peers(d), model);
                assert_eq!(d.see().len(), n);
                if n > 0 {
                    assert_eq!(d.see().first_peer(), PeerId(model[0]));
                }
                for (i, peer) in model.iter().enumerate() {
                    let at = if timed { u32::from(*peer) + 1 } else { 0 };
                    assert_eq!((d.see().id(i), d.see().at(i)), (id, at));
                }
                let one = n == 1 && id == 0;
                let least = if one {
                    0
                } else {
                    n.next_multiple_of(2) * octets
                };
                let most = if goes {
                    least.max(n * octets * 4 / 3) + 2 * octets
                } else {
                    least
                };
                assert!((least..=most).contains(&d.see().heap_bytes()), "{n}");
            };
            for peer in 0..1200 {
                d.it().push(kept(peer), id);
                model.push(peer);
                if timed {
                    d.it().set_at(model.len() - 1, u32::from(peer) + 1);
                }
                check(&d, &model, false);
                let last = model.len() - 1;
                if peer % 3 == 0 {
                    d.it().promote(last);
                    model.swap(0, last);
                    check(&d, &model, false);
                }
            }
            // Longer ones than there is room for in a page of the usual size.
            for step in 0.. {
                let i = step * 7 % model.len();
                assert_eq!(d.it().remove(i).peer(), PeerId(model.remove(i)));
                check(&d, &model, true);
                if model.is_empty() {
                    break;
                }
            }
        }
    }

    #[test]
    fn same_route_means_same_peer_and_attribute_set() {
        let a = route(1);
        let b = Route {
            attrs: Arc::clone(&a.attrs),
            peer: PeerId(2),
            ..a.clone()
        };
        assert!(a.same(&a.clone()));
        assert!(!a.same(&b));
        // Equal attributes in another allocation are a different set.
        assert!(!a.same(&route(1)));
        let valid = Route {
            verdicts: Verdicts::new(RovState::Valid, AspaState::Disabled),
            ..a.clone()
        };
        assert!(a.same(&valid) && !a.same_state(&valid));
        // So is one policy set another state for.
        let set = Route {
            verdicts: a.verdicts.with_set(Some(RovState::Valid)),
            ..a.clone()
        };
        assert!(a.same(&set) && !a.same_state(&set));
        assert_eq!(set.effective_rov(), RovState::Valid);
        assert_eq!(a.effective_rov(), RovState::Disabled);
        assert!(Arc::ptr_eq(a.received(), &a.attrs));
    }

    #[test]
    fn held_routes_follow_the_candidates() {
        let mut d = Lone::default();
        d.it().push(held(1), 0);
        // Only a held route: no best.
        assert!(d.see().best().is_none());
        assert_eq!(d.see().candidates(), 0);
        d.it().push(kept(2), 0);
        d.it().push(held(3), 0);
        d.it().push(kept(4), 0);
        assert_eq!(peers(&d), vec![2, 4, 1, 3]);
        assert_eq!(d.see().candidates(), 2);
        assert_eq!(d.see().best().unwrap().peer(), PeerId(2));
        // A candidate that becomes held moves behind the candidates, and
        // back.
        let old = d.it().replace(0, held(2));
        assert!(!old.is_held());
        assert_eq!(peers(&d), vec![4, 1, 3, 2]);
        d.it().replace(3, kept(2));
        assert_eq!(peers(&d), vec![4, 2, 1, 3]);
        assert_eq!(d.it().remove(1).peer(), PeerId(2));
        assert_eq!(peers(&d), vec![4, 1, 3]);
    }

    #[test]
    fn a_path_identifier_other_than_zero_makes_a_destination_of_paths() {
        // RFC 7911 §2: a path is told apart by its prefix and identifier,
        // so a peer may have several routes here.
        let mut d = Lone::default();
        d.it().push(kept(1), 0);
        assert_matches!(d.of, Destination::One(_));
        d.it().push(kept(2), 0);
        assert!(matches!(d.see().slots(), Slots::Many(_)));
        // Peer 2 sends a second path, with identifier 7.
        assert_eq!(d.see().position(PeerId(2), 7), None);
        d.it().push(kept(2), 7);
        assert!(matches!(d.see().slots(), Slots::Paths(_)));
        assert_eq!(ids(&d), vec![(1, 0), (2, 0), (2, 7)]);
        assert_eq!(d.see().position(PeerId(2), 0), Some(1));
        assert_eq!(d.see().position(PeerId(2), 7), Some(2));
        assert_eq!(d.see().position(PeerId(2), 8), None);
        assert_eq!(d.see().position_of_peer(PeerId(2)), Some(1));
        // Held routes go last, whatever their identifier.
        d.it().push(held(3), 4);
        d.it().push(kept(3), 5);
        assert_eq!(ids(&d), vec![(1, 0), (2, 0), (2, 7), (3, 5), (3, 4)]);
        assert_eq!(d.see().candidates(), 4);
        // Promotion moves a route with its identifier.
        d.it().promote(2);
        assert_eq!(ids(&d), vec![(2, 7), (2, 0), (1, 0), (3, 5), (3, 4)]);
        assert_eq!(d.see().best().unwrap().peer(), PeerId(2));
        assert_eq!(d.see().id(0), 7);
        // A replacement keeps the identifier, also across held and not.
        let old = d.it().replace(1, held(2));
        assert!(!old.is_held());
        assert_eq!(ids(&d), vec![(2, 7), (1, 0), (3, 5), (3, 4), (2, 0)]);
        d.it().replace(3, kept(3));
        assert_eq!(ids(&d), vec![(2, 7), (1, 0), (3, 5), (3, 4), (2, 0)]);
        d.it().sort_candidates_first();
        assert_eq!(d.see().candidates(), 4);
        // Removing the routes with identifiers takes the destination back
        // to its plain form, with whatever is left.
        assert_eq!(d.it().remove(0).peer(), PeerId(2));
        assert_eq!(d.it().remove(1).peer(), PeerId(3));
        assert!(
            matches!(d.see().slots(), Slots::Paths(_)),
            "(3, 4) is still here"
        );
        assert_eq!(d.it().remove(1).peer(), PeerId(3));
        assert_eq!(ids(&d), vec![(1, 0), (2, 0)]);
        assert!(matches!(d.see().slots(), Slots::Many(_)));
        d.it().remove(0);
        assert_matches!(d.of, Destination::One(_));
    }

    #[test]
    fn a_first_route_with_an_identifier_is_a_destination_of_paths() {
        let mut d = Lone::default();
        d.it().push(kept(1), 3);
        assert!(matches!(d.see().slots(), Slots::Paths([_])));
        assert_eq!(d.see().position(PeerId(1), 3), Some(0));
        assert_eq!(d.see().position(PeerId(1), 0), None);
        assert_eq!(d.it().remove(0).peer(), PeerId(1));
        assert!(d.see().is_empty());
        // Identifier zero from an ADD-PATH peer is a plain route.
        d.it().push(kept(1), 0);
        assert_matches!(d.of, Destination::One(_));
        assert_eq!(d.see().position(PeerId(1), 0), Some(0));
    }

    #[test]
    fn family_map() {
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let mut m: FamilyMap<usize> = FamilyMap::default();
        assert!(m.get(v4).is_none());
        *m.or_default(v6) += 2;
        *m.or_default(v6) += 1;
        m.insert(v4, 7);
        assert_eq!(m.get(v6), Some(&3));
        assert_eq!(m.get(v4), Some(&7));
        m.insert(v4, 8);
        assert_eq!(m.values().sum::<usize>(), 11);
        for (_, v) in m.iter_mut() {
            *v += 1;
        }
        assert_eq!(m.iter().collect::<Vec<_>>(), vec![(v6, &4), (v4, &9)]);
        assert_eq!(m.remove(v6), Some(4));
        assert_eq!(m.remove(v6), None);
        assert_eq!(m.get_mut(v4).copied(), Some(9));
    }

    /// What is done to a destination, to a route by its place among those there are.
    #[derive(Clone, Debug)]
    enum Done {
        Push { peer: u16, id: u32, held: bool },
        Remove(usize),
        Replace(usize, bool),
        Promote(usize),
        Overtake(usize),
        Second(usize),
        Third(usize),
        Others(usize, usize),
        Sort,
        Changed(usize, u32),
    }

    fn done() -> impl Strategy<Value = Done> {
        prop_oneof![
            4 => (0u16..5, prop_oneof![3 => Just(0), 1 => 1u32..3], any::<bool>())
                .prop_map(|(peer, id, held)| Done::Push { peer, id, held }),
            2 => any::<usize>().prop_map(Done::Remove),
            2 => (any::<usize>(), any::<bool>()).prop_map(|(i, held)| Done::Replace(i, held)),
            1 => any::<usize>().prop_map(Done::Promote),
            1 => any::<usize>().prop_map(Done::Overtake),
            1 => any::<usize>().prop_map(Done::Second),
            1 => any::<usize>().prop_map(Done::Third),
            2 => any::<(usize, usize)>().prop_map(|(i, j)| Done::Others(i, j)),
            1 => Just(Done::Sort),
            4 => (any::<usize>(), 1u32..100).prop_map(|(i, at)| Done::Changed(i, at)),
        ]
    }

    proptest! {
           /// Each time stays with its route, and nothing else differs from a destination without.
           #[test]
           fn a_time_goes_where_its_route_goes(steps in prop::collection::vec(done(), 0..40)) {
               let (mut plain, mut timed) = (Lone::default(), Lone::default());
               let mut times = std::collections::BTreeMap::new();
               let one = |peer, is_held: bool| if is_held { held(peer) } else { kept(peer) };
               for step in steps {
                   let n = plain.see().len();
                   let candidates = plain.see().candidates();
                   let both = [&mut plain, &mut timed];
                   match step {
                       Done::Push { peer, id, held } => {
                           if both[0].see().position(PeerId(peer), id).is_none() {
                               for d in both {
                                   d.it().push(one(peer, held), id);
                               }
                               times.insert((peer, id), 0);
                           }
                       }
                       Done::Remove(i) if n > 0 => {
                           times.remove(&ids(both[0])[i % n]);
                           let gone = both.map(|d| d.it().remove(i % n).peer());
                           prop_assert_eq!(gone[0], gone[1]);
                       }
                       Done::Replace(i, held) if n > 0 => {
                           let (peer, _) = ids(both[0])[i % n];
                           let old = both.map(|d| d.it().replace(i % n, one(peer, held)).peer());
                           prop_assert_eq!(old, [PeerId(peer); 2]);
                       }
                       Done::Promote(i) if candidates > 0 => {
                           for d in both {
                               d.it().promote(i % candidates);
                           }
                       }
                       Done::Overtake(i) if candidates > 1 => {
                           for d in both {
                               d.it().overtake(1 + i % (candidates - 1));
                           }
                       }
                       Done::Second(i) if candidates > 1 => {
                           for d in both {
                               d.it().rank_second(1 + i % (candidates - 1));
                           }
                       }
                       Done::Third(i) if candidates > 2 => {
                           for d in both {
                               d.it().rank_third(2 + i % (candidates - 2));
                           }
                       }
                       Done::Others(i, j) if candidates > 2 && both[0].see().has_paths() => {
                           let i = 1 + i % (candidates - 1);
                           let j = 1 + (i + j % (candidates - 2)) % (candidates - 1);
                           let these = [i, j].map(|i| ids(both[0])[i]);
                           let first = ids(both[0])[0];
                           for d in both {
                               d.it().set_others([Other::At(i), Other::At(j)]);
                               let now = d.see().others().map(|o| match o {
                                   Other::At(i) => ids(d)[i],
                                   _ => unreachable!(),
                               });
                               prop_assert_eq!((now, ids(d)[0]), (these, first));
                           }
                       }
                       Done::Sort => {
                           for d in both {
    d.it().sort_candidates_first();
    }
                       }
                       Done::Changed(i, at) if n > 0 => {
                           times.insert(ids(&plain)[i % n], at);
                           timed.it().set_at(i % n, at);
                       }
                       _ => {}
                   }
                   prop_assert_eq!(ids(&plain), ids(&timed));
                   prop_assert_eq!(plain.see().ranked(), timed.see().ranked());
                   prop_assert_eq!(plain.see().first_peer(), timed.see().first_peer());
                   prop_assert_eq!(plain.see().candidates(), timed.see().candidates());
                   prop_assert_eq!(plain.see().has_paths(), timed.see().has_paths());
                   prop_assert_eq!(plain.see().others(), timed.see().others());
                   for (i, whose) in ids(&timed).iter().enumerate() {
                       prop_assert_eq!(timed.see().at(i), times[whose]);
                       prop_assert_eq!(plain.see().at(i), 0);
                   }
               }
               timed.it().forget_times();
               prop_assert_eq!(ids(&plain), ids(&timed));
               prop_assert_eq!(plain.see().ranked(), timed.see().ranked());
               prop_assert_eq!(plain.see().is_timed(), timed.see().is_timed());
           }
       }
    /// What is done to a table.
    #[derive(Clone, Debug)]
    enum Step {
        /// Destination, peer, Path Identifier.
        Announce(u32, u16, u32, bool),
        /// The peer's first route there, if it has one, and the destination if that was the last.
        Withdraw(u32, u16),
        Replace(u32, u16, bool),
        Changed(u32, u32),
        /// A destination goes with all of its routes.
        Forget(u32),
        /// A peer goes.
        Gone(u16),
        /// Destinations go though they have routes, in either way that has of all of them.
        Divisible(u32, bool),
        NoTimes,
        Tidy(bool),
    }

    fn step() -> impl Strategy<Value = Step> {
        let n = 0u32..40;
        let id = || prop_oneof![4 => Just(0), 1 => 1u32..3];
        prop_oneof![
            40 => (n.clone(), 0u16..12, id(), any::<bool>())
                .prop_map(|(n, peer, id, held)| Step::Announce(n, peer, id, held)),
            15 => (n.clone(), 0u16..12).prop_map(|(n, peer)| Step::Withdraw(n, peer)),
            5 => (n.clone(), 0u16..12, any::<bool>())
                .prop_map(|(n, peer, held)| Step::Replace(n, peer, held)),
            4 => (n.clone(), 1u32..9).prop_map(|(n, at)| Step::Changed(n, at)),
            2 => n.prop_map(Step::Forget),
            1 => (0u16..12).prop_map(Step::Gone),
            2 => (2u32..5, any::<bool>()).prop_map(|(by, glances)| Step::Divisible(by, glances)),
            1 => Just(Step::NoTimes),
            8 => any::<bool>().prop_map(Step::Tidy),
        ]
    }

    /// An IPv4 prefix, or an IPv6 one.
    fn net(n: u32) -> Prefix {
        if n.is_multiple_of(3) {
            let addr = std::net::Ipv6Addr::from_bits(u128::from(n) << 80);
            Prefix::V6 { addr, len: 48 }
        } else {
            Prefix::V4 {
                addr: Ipv4Addr::from_bits(n << 8),
                len: 24,
            }
        }
    }

    proptest! {
                 /// Whatever happens to a table, its slices are those of its destinations, no one's is
                 /// another's, and none is left over.
                 #[test]
                 fn a_table_forgets_no_slice(steps in prop::collection::vec(step(), 0..400)) {
                     let mut table = Table::default();
                     let mut model = std::collections::BTreeMap::<u32, Vec<(u16, u32)>>::new();
                     for step in steps {
                         match step {
                             Step::Announce(n, peer, id, is_held) => {
                                 let route = if is_held { held(peer) } else { kept(peer) };
                                 let of = model.entry(n).or_default();
                                 if of.is_empty() {
                                     match Ipv4Key::new(net(n)) {
                                         Some(k) => table.v4().insert_new(k, route, id),
                                         None => table.v6().insert_new(net(n), route, id),
                                     }
                                 } else if of.contains(&(peer, id)) {
                                     continue;
                                 } else {
                                     table.get_mut(net(n)).unwrap().push(route, id);
                                 }
                                 of.push((peer, id));
                             }
                             Step::Withdraw(n, peer) => {
                                 let Some(mut dest) = table.get_mut(net(n)) else { continue };
                                 let Some(i) = dest.position_of_peer(PeerId(peer)) else { continue };
                                 let whose = (peer, dest.id(i));
                                 dest.remove(i);
                                 if dest.is_empty() {
                                     table.remove(net(n));
                                 }
                                 let of = model.get_mut(&n).unwrap();
                                 of.retain(|w| *w != whose);
                                 if of.is_empty() {
                                     model.remove(&n);
                                 }
                             }
                             Step::Replace(n, peer, is_held) => {
                                 let Some(mut dest) = table.get_mut(net(n)) else { continue };
                                 let Some(i) = dest.position_of_peer(PeerId(peer)) else { continue };
                                 dest.replace(i, if is_held { held(peer) } else { kept(peer) });
                             }
                             Step::Changed(n, at) => {
                                 if let Some(mut dest) = table.get_mut(net(n)) {
                                     dest.set_at(0, at);
                                 }
                             }
                             Step::Forget(n) => {
                                 table.remove(net(n));
                                 model.remove(&n);
                             }
                             Step::Gone(peer) => {
                                 let peer_gone = |dest: &mut DestMut<'_>| {
                                     while let Some(i) = dest.position_of_peer(PeerId(peer)) {
                                         dest.remove(i);
                                     }
                                     !dest.is_empty()
                                 };
                                 table.retain_with(&mut (), |(), some| {
                                     some.iter().for_each(|d| assert!(!d.is_empty()));
                                 }, |(), _, dest| peer_gone(dest));
                                 model.retain(|_, of| {
          of.retain(|(p, _)| *p != peer);
          !of.is_empty()
          });
                             }
                             Step::Divisible(by, glances) => {
                                 let stays = |p| !(0..40).any(|n| n % by == 0 && net(n) == p);
    if glances {
    table.retain_with(&mut (), |(), _| {}, |(), p, _| stays(p));
    } else {
    table.retain(|p, _| stays(p));
    }
                                 model.retain(|n, _| n % by != 0);
                             }
                             Step::NoTimes => {
          fn forget(dest: &mut DestMut<'_>) {
          dest.forget_times();
          }
          table.for_each_mut(forget);
          }
                             Step::Tidy(at_once) => {
       // Whatever there is of it, and what others do meanwhile.
       if at_once {
       table.tidy_all();
       } else if table.tidied.is_none() {
       table.slabs.begin_to_tidy();
       table.tidied = Some(0);
       } else {
       table.tidy();
       }
       }
                         }
                         prop_assert!(table.is_whole());
                         prop_assert_eq!(table.iter().count(), model.len());
                         for (n, of) in &model {
                             let dest = table.get(net(*n)).unwrap();
                             let mut there: Vec<_> = dest.iter().map(|(r, id)| (r.peer().0, id)).collect();
                             prop_assert_eq!(dest.first_peer().0, there[0].0);
                             let mut want = of.clone();
                             there.sort_unstable();
                             want.sort_unstable();
                             prop_assert_eq!(there, want);
                         }
                     }
                     for n in 0..40 {
                         table.remove(net(n));
                     }
                     prop_assert_eq!(table.slabs.octets(), (0, 0));
                 }
             }

    #[test]
    fn a_table_that_shrinks_gives_its_room_back() {
        // IPv4 ones, in an order that has nothing to do with that of the table.
        let all = 40_000u32;
        let nth = |i: u32| net(i * 7919 % all * 3 + 1);
        let mut table = Table::default();
        for i in 0..all {
            let key = Ipv4Key::new(nth(i)).unwrap();
            table.v4().insert_new(key, kept(0), 0);
        }
        for peer in 1..6 {
            for i in 0..all {
                table.get_mut(nth(i)).unwrap().push(kept(peer), 0);
                table.tidy();
                let (used, held) = table.slabs.octets();
                assert!(held <= Table::TIDY || held / 2 <= used);
            }
        }
        assert_eq!(table.slabs.octets().0, 40_000 * 48);
        // The pages of slices that all destinations have grown out of are gone.
        assert!(table.slabs.octets().1 < 40_000 * 49);
        // One in twenty is left, anywhere in the pages.
        for i in (0..all).filter(|i| i % 20 != 0) {
            table.remove(nth(i));
            table.tidy();
        }
        let (used, held) = table.slabs.octets();
        assert_eq!(used, 2_000 * 48);
        assert!(held <= Table::TIDY, "{held}");
        assert!(table.is_whole());
    }
}
