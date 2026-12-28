//! How the RIB holds routes. A full table has a million destinations or
//! more, so what one costs is what the RIB costs: a destination is 16
//! octets in its table, with its first route inline and no allocation of
//! its own until a second peer sends a route to it, and a route is 8
//! ([`Packed`]).

use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_rpki::{AspaState, RovState};
use bgpfc_wire::types::AddressFamily;

use crate::Held;
use crate::attr_set::AttrSet;
use crate::nexthop::Target;
use crate::pool::{AttrPool, Packed};
use crate::prefix_map::PrefixMap;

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

/// What stands beside the pointer to several routes: what a peer that goes asks of a million
/// destinations is to be asked here, and not where the routes are.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Head {
    /// The peer of the first route.
    first: PeerId,
    /// How many slots of an array have a route, the first ones. All of a boxed slice do.
    len: u8,
    /// The second candidate is the best of those but the first, so the best once that goes,
    /// or there is none. Never known of routes with Path Identifiers.
    ranked: bool,
}

/// What several routes are held as in one form of a [`Destination`]: an array whose length is
/// one of a few. A pointer to a slice would have its length with it, in eight octets more.
trait Form: Member {
    /// Whether it has no room for Path Identifiers.
    const PLAIN: bool;

    /// How many routes an array has room for at the most.
    const MOST: usize;

    /// `n` slots with nothing in them, and perhaps a few more ([`Form::room_for`]).
    fn room(n: usize) -> Destination;

    /// How many slots there are for `n` routes.
    fn room_for(n: usize) -> usize;

    /// The routes of `dest`, if it has them in an array of this form.
    fn few(dest: &Destination) -> Option<&[Self]>;

    /// The same, mutably; none if there is no such array.
    fn few_mut(dest: &mut Destination) -> &mut [Self];

    /// Every slot of `dest`, those with nothing in them too; none if it has another form.
    fn all(dest: &mut Destination) -> &mut [Self];

    /// Have the slots for `n` routes, with the first `n` of those there are.
    fn refit(dest: &mut Destination, n: usize);
}

/// Makes [`Destination`] of a list of the forms it has with several routes: of each what a slot
/// is, whether it is a plain one, the variant with a boxed slice,
/// and those with arrays, the smaller before the larger.
macro_rules! destination {
    ($($(#[$doc:meta])* $form:ident $member:ty, $plain:literal, $more:ident { $($few:ident $n:literal,)* })*) => {
        /// Every route to one destination: the candidates first, the best of them
        /// first of all (Phase 2 moves it there), then the routes held for their
        /// validation state or their next hop (see [`Held`]). One route is held
        /// inline; more go in an array behind a pointer.
        ///
        /// A route is told apart by its peer and its Path Identifier (RFC 7911
        /// §2: "the combination of the address prefix and the Path Identifier").
        /// A peer without ADD-PATH has one route per destination, with identifier
        /// zero, and its destinations are `One` or have the form [`Slots::Many`]. Only when
        /// a peer sends a route with an identifier other than zero does the
        /// destination get the form [`Slots::Paths`], which holds each route beside its
        /// identifier; it goes back to the plain form once every identifier is
        /// zero again.
        ///
        /// While it is kept when each route last changed, both have it beside each route,
        /// where it goes wherever the route does; `One` has room for it in any case.
        #[derive(Debug, Default)]
        pub(crate) enum Destination {
            /// No route, while the destination is being removed.
            #[default]
            Empty,
            /// One route, the common case.
            One(Timed<Packed>),
            $($($few {
                head: Head,
                routes: Box<[$member; $n]>,
            },)*
            /// More than the largest array has room for. The length is in an allocation of
            /// its own, which takes 32 octets.
            $more {
                head: Head,
                routes: Box<Box<[$member]>>,
            },)*
        }

        /// The routes of a [`Destination`], in the form it has them in.
        #[derive(Clone, Copy)]
        enum Slots<'a> {
            $($(#[$doc])* $form(&'a [$member]),)*
        }

        /// As [`Slots`], mutably.
        enum SlotsMut<'a> {
            $($(#[$doc])* $form(&'a mut [$member]),)*
        }

        impl Destination {
            #[inline]
            fn slots(&self) -> Slots<'_> {
                if let Destination::One(r) = self {
                    return Slots::ManyTimed(std::slice::from_ref(r));
                }
                match Packed::few(self) {
                    Some(routes) => Slots::Many(routes),
                    None => self.other_slots(),
                }
            }

            /// Those of a destination that has none in an array of the plain form: apart, so
            /// that [`Destination::slots`] is short enough to be part of what asks for it.
            fn other_slots(&self) -> Slots<'_> {
                $(if let Some(routes) = <$member>::few(self) {
                    return Slots::$form(routes);
                })*
                match self {
                    $(Destination::$more { routes, .. } => Slots::$form(routes),)*
                    _ => Slots::Many(&[]),
                }
            }

            #[inline]
            fn slots_mut(&mut self) -> SlotsMut<'_> {
                match self {
                    Destination::One(r) => SlotsMut::ManyTimed(std::slice::from_mut(r)),
                    $($(Destination::$few { .. })|* => {
                        SlotsMut::$form(<$member>::few_mut(self))
                    }
                    Destination::$more { routes, .. } => SlotsMut::$form(routes),)*
                    Destination::Empty => SlotsMut::Many(&mut []),
                }
            }

            #[inline]
            fn head(&self) -> Option<&Head> {
                match self {
                    Destination::Empty | Destination::One(_) => None,
                    $($(Destination::$few { head, .. } => Some(head),)*
                    Destination::$more { head, .. } => Some(head),)*
                }
            }

            #[inline]
            fn head_mut(&mut self) -> Option<&mut Head> {
                match self {
                    Destination::Empty | Destination::One(_) => None,
                    $($(Destination::$few { head, .. } => Some(head),)*
                    Destination::$more { head, .. } => Some(head),)*
                }
            }

            /// Heap octets owned beyond the destination itself.
            ///
            /// Time: O(1).
            #[cfg(any(test, feature = "profiling"))]
            pub(crate) fn heap_bytes(&self) -> usize {
                match self {
                    Destination::Empty | Destination::One(_) => 0,
                    $($(Destination::$few { routes, .. } => size_of_val(&**routes),)*
                    Destination::$more { routes, .. } => {
                        size_of_val(&**routes) + size_of_val(&***routes)
                    })*
                }
            }
        }

        $(impl Form for $member {
            const PLAIN: bool = $plain;

            const MOST: usize = {
                let all = [$($n),*];
                all[all.len() - 1]
            };

            fn room(n: usize) -> Destination {
                let head = Head { first: NOBODY, len: 0, ranked: false };
                $(if n <= $n {
                    let routes = Box::new([const { <$member>::NOTHING }; $n]);
                    return Destination::$few { head, routes };
                })*
                let routes = std::iter::repeat_with(|| <$member>::NOTHING).take(n).collect();
                Destination::$more { head, routes: Box::new(routes) }
            }

            fn room_for(n: usize) -> usize {
                $(if n <= $n {
                    return $n;
                })*
                n
            }

            // A look into a table of lengths, once it is compiled, and no jump: what is done
            // with the routes is not in the match, where it would be a hundred times.
            #[inline]
            fn few(dest: &Destination) -> Option<&[Self]> {
                let (all, head): (&[Self], &Head) = match dest {
                    $(Destination::$few { head, routes } => (&routes[..], head),)*
                    _ => return None,
                };
                all.get(..usize::from(head.len))
            }

            #[inline]
            fn few_mut(dest: &mut Destination) -> &mut [Self] {
                let (all, head): (&mut [Self], &Head) = match dest {
                    $(Destination::$few { head, routes } => (&mut routes[..], head),)*
                    _ => return &mut [],
                };
                &mut all[..usize::from(head.len)]
            }

            fn all(dest: &mut Destination) -> &mut [Self] {
                match dest {
                    $(Destination::$few { routes, .. } => &mut routes[..],)*
                    Destination::$more { routes, .. } => routes,
                    _ => &mut [],
                }
            }

            fn refit(dest: &mut Destination, n: usize) {
                if n > Self::MOST && let Destination::$more { routes, .. } = dest {
                    // Grown by one: a doubling would leave room that nothing fills.
                    let mut v = mem::take(&mut **routes).into_vec();
                    v.reserve_exact(n.saturating_sub(v.len()));
                    v.resize_with(n, || <$member>::NOTHING);
                    **routes = v.into_boxed_slice();
                    return;
                }
                let mut to = Self::room(n);
                for (to, from) in Self::all(&mut to).iter_mut().zip(Self::all(dest)) {
                    mem::swap(to, from);
                }
                if let (Some(to), Some(from)) = (to.head_mut(), dest.head()) {
                    *to = *from;
                }
                *dest = to;
            }
        })*
    };
}

// The C library gives 24 octets, or 40, or 56 and so on, to who asks for less. Each of these
// arrays has the slots that one of those has room for, up to 520 octets, so that none takes
// more than a boxed slice of the routes alone would.
destination! {
    /// Two routes or more, or none.
    Many Packed, true, ManyMore {
        Many3 3, Many5 5, Many7 7, Many9 9, Many11 11, Many13 13, Many15 15, Many17 17,
        Many19 19, Many21 21, Many23 23, Many25 25, Many27 27, Many29 29, Many31 31, Many33 33,
        Many35 35, Many37 37, Many39 39, Many41 41, Many43 43, Many45 45, Many47 47, Many49 49,
        Many51 51, Many53 53, Many55 55, Many57 57, Many59 59, Many61 61, Many63 63, Many65 65,
    }
    /// The same, with when each last changed; and one route.
    ManyTimed Timed<Packed>, true, TimedMore {
        Timed2 2, Timed3 3, Timed4 4, Timed6 6, Timed7 7, Timed8 8, Timed10 10, Timed11 11,
        Timed12 12, Timed14 14, Timed15 15, Timed16 16, Timed18 18, Timed19 19, Timed20 20,
        Timed22 22, Timed23 23, Timed24 24, Timed26 26, Timed27 27, Timed28 28, Timed30 30,
        Timed31 31, Timed32 32, Timed34 34, Timed35 35, Timed36 36, Timed38 38, Timed39 39,
        Timed40 40, Timed42 42, Timed43 43,
    }
    /// Routes with Path Identifiers, at least one of them not zero.
    Paths PathRoute, false, PathsMore {
        Paths2 2, Paths3 3, Paths4 4, Paths6 6, Paths7 7, Paths8 8, Paths10 10, Paths11 11,
        Paths12 12, Paths14 14, Paths15 15, Paths16 16, Paths18 18, Paths19 19, Paths20 20,
        Paths22 22, Paths23 23, Paths24 24, Paths26 26, Paths27 27, Paths28 28, Paths30 30,
        Paths31 31, Paths32 32, Paths34 34, Paths35 35, Paths36 36, Paths38 38, Paths39 39,
        Paths40 40, Paths42 42, Paths43 43,
    }
    /// The same, with when each last changed.
    PathsTimed Timed<PathRoute>, false, PathsTimedMore {
        PathsTimed1 1, PathsTimed2 2, PathsTimed3 3, PathsTimed4 4, PathsTimed5 5,
        PathsTimed6 6, PathsTimed7 7, PathsTimed8 8, PathsTimed9 9, PathsTimed10 10,
        PathsTimed11 11, PathsTimed12 12, PathsTimed13 13, PathsTimed14 14, PathsTimed15 15,
        PathsTimed16 16, PathsTimed17 17, PathsTimed18 18, PathsTimed19 19, PathsTimed20 20,
        PathsTimed21 21, PathsTimed22 22, PathsTimed23 23, PathsTimed24 24, PathsTimed25 25,
        PathsTimed26 26, PathsTimed27 27, PathsTimed28 28, PathsTimed29 29, PathsTimed30 30,
        PathsTimed31 31, PathsTimed32 32,
    }
}

/// A route with its Path Identifier and when it last changed, as it goes from one form of a
/// destination to another.
type Whole = (Packed, u32, u32);

/// What the C library takes for `octets`.
fn block(octets: usize) -> usize {
    (octets + 8).next_multiple_of(16).max(32)
}

/// The peer of the first of `routes`; [`NOBODY`] if there is none.
fn first_of<M: Member>(routes: &[M]) -> PeerId {
    routes.first().map_or(NOBODY, |r| r.route().peer())
}

/// No peer's slot.
const NOBODY: PeerId = PeerId(u16::MAX);

impl Destination {
    /// A destination of the `n` routes `all`, in the form that `M` is the slot of.
    fn several<M: Form>(n: usize, all: impl IntoIterator<Item = Whole>, ranked: bool) -> Self {
        let mut dest = M::room(n);
        for (slot, (route, id, at)) in M::all(&mut dest).iter_mut().zip(all) {
            *slot = M::new(route, id, at);
        }
        dest.has_now::<M>(n, ranked);
        dest
    }

    /// A destination of `all`, in the form for what is known of them: with room for when each
    /// last changed if `timed`.
    fn of(mut all: Vec<Whole>, ranked: bool, timed: bool) -> Destination {
        let n = all.len();
        match (all.iter().all(|(_, id, _)| *id == 0), timed) {
            (true, _) if n < 2 => all.pop().map_or(Destination::Empty, |(route, id, at)| {
                Destination::One(Timed::new(route, id, at))
            }),
            (true, false) => Destination::several::<Packed>(n, all, ranked),
            (true, true) => Destination::several::<Timed<Packed>>(n, all, ranked),
            (false, false) => Destination::several::<PathRoute>(n, all, ranked),
            (false, true) => Destination::several::<Timed<PathRoute>>(n, all, ranked),
        }
    }

    /// Say what is to be said beside the pointer, of `n` routes in a form that `M` is the slot
    /// of.
    fn has_now<M: Form>(&mut self, n: usize, ranked: bool) {
        let head = Head {
            first: first_of(M::all(self)),
            // An array has no more than 65. Nothing asks it of a boxed slice.
            len: u8::try_from(n).unwrap_or(u8::MAX),
            ranked: ranked && M::PLAIN,
        };
        if let Some(there) = self.head_mut() {
            *there = head;
        }
    }

    /// Put `new` before the route at `i`, in a form that `M` is the slot of.
    fn insert<M: Form>(&mut self, i: usize, (route, id, at): Whole, ranked: bool) {
        let n = self.len();
        if M::all(self).len() == n {
            M::refit(self, n + 1);
        }
        // What moves is what comes behind it, which is little: one after the other.
        let mut new = M::new(route, id, at);
        for slot in &mut M::all(self)[i..=n] {
            mem::swap(slot, &mut new);
        }
        self.has_now::<M>(n + 1, ranked);
    }

    /// Take out the route at `i` of two or more, none of which has a Path Identifier, in a
    /// form that `M` is the slot of.
    fn take_out<M: Form>(&mut self, i: usize, ranked: bool) -> Packed {
        let left = self.len() - 1;
        let all = M::all(self);
        let mut gone = M::NOTHING;
        for slot in all[i..=left].iter_mut().rev() {
            mem::swap(slot, &mut gone);
        }
        let gone = gone.into_route();
        if left == 1 {
            let last = mem::replace(&mut all[0], M::NOTHING);
            let at = last.time();
            *self = Destination::One(Timed::new(last.into_route(), 0, at));
            return gone;
        }
        // An allocation 16 octets smaller is not worth another one: the C library leaves a
        // slice made that much shorter where it is, too. A boxed slice has no empty slots.
        let spare = block(size_of_val(all)) - block(size_of::<M>() * M::room_for(left));
        if spare > 16 || all.len() > M::MOST {
            M::refit(self, left);
        }
        self.has_now::<M>(left, ranked);
        gone
    }

    /// A destination of one route, which `id` is the Path Identifier of.
    ///
    /// Time: O(1).
    pub(crate) fn single(route: Packed, id: u32) -> Destination {
        if id == 0 {
            Destination::One(Timed::new(route, 0, 0))
        } else {
            Destination::several::<PathRoute>(1, [(route, id, 0)], false)
        }
    }

    /// How many routes the destination holds.
    ///
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        slots!(self, s => s.len())
    }

    /// The `i`th route; the candidates come first.
    ///
    /// Time: O(1).
    pub(crate) fn route(&self, i: usize) -> &Packed {
        slots!(self, s => s[i].route())
    }

    /// The `i`th route, mutably.
    ///
    /// Time: O(1).
    pub(crate) fn route_mut(&mut self, i: usize) -> &mut Packed {
        slots_mut!(self, s => s[i].route_mut())
    }

    /// The Path Identifier of the `i`th route; zero if its peer sent none.
    ///
    /// Time: O(1).
    pub(crate) fn id(&self, i: usize) -> u32 {
        slots!(self, s => s[i].id())
    }

    /// Every route with its Path Identifier, candidates first.
    ///
    /// Time: O(1), and each route O(1).
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Packed, u32)> {
        fn at<M: Member>(all: &[M], i: usize) -> Option<(&Packed, u32)> {
            all.get(i).map(|r| (r.route(), r.id()))
        }
        let slots = self.slots();
        (0..).map_while(move |i| match slots {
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
    pub(crate) fn best(&self) -> Option<&Packed> {
        // One match, as `routes().first()` was before identifiers: this is
        // called for every route that comes and goes.
        slots!(self, s => s.first().map(Member::route)).filter(|r| !r.is_held())
    }

    /// Fetch the routes from main memory, but for those of a destination with very many.
    ///
    /// Time: O(1).
    pub(crate) fn fetch(&self) {
        slots!(self, s => for some in s.chunks(s.first().map_or(1, |r| 64 / size_of_val(r))).take(4) {
            bgpfc_sys::fetch(some);
        });
    }

    /// The two routes that come first: a new one is compared with those.
    ///
    /// Time: O(1).
    pub(crate) fn foremost(&self) -> [Option<&Packed>; 2] {
        slots!(self, s => [0, 1].map(|i| s.get(i).map(Member::route)))
    }

    /// How many of the routes are candidates; they come first.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn candidates(&self) -> usize {
        slots!(self, s => s.partition_point(|r| !r.route().is_held()))
    }

    /// Time: O(1).
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The candidate at `i`, with its Path Identifier.
    ///
    /// Time: O(1).
    pub(crate) fn candidate(&self, i: usize) -> Option<(&Packed, u32)> {
        slots!(self, s => s.get(i).map(|r| (r.route(), r.id())))
    }

    /// Whether a route here, but the one at `except`, has next hop `addr`.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn has_next_hop(&self, pool: &AttrPool, to: Target, except: Option<usize>) -> bool {
        let hint = Hint::through(to.addr);
        slots!(self, s => s
        .iter()
        .enumerate()
        .any(|(i, r)| Some(i) != except && pool.uses(r.route(), to, hint)))
    }

    /// Whether a route here has the next hop of `other`.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn shares_next_hop(&self, pool: &AttrPool, other: &Packed) -> bool {
        slots!(self, s => s.iter().any(|r| pool.same_hop(r.route(), other)))
    }

    /// Something of its routes, to have them at hand
    /// ([`PrefixMap::retain_with`]).
    ///
    /// Time: O(1).
    pub(crate) fn glance(&self) -> u32 {
        slots!(self, s => s.first().map_or(0, |r| r.id() + u32::from(r.route().has_med())))
    }

    /// The index of the route `peer` sent with Path Identifier `id` (zero
    /// for a peer that sends none).
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position(&self, peer: PeerId, id: u32) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| r.route().peer() == peer && r.id() == id))
    }

    /// The identifiers of the routes `peer` sent.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn ids_of(&self, peer: PeerId) -> Vec<u32> {
        slots!(self, s => s.iter().filter(|r| r.route().peer() == peer).map(Member::id).collect())
    }

    /// The index of a route `peer` sent, whichever its identifier.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position_of_peer(&self, peer: PeerId) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| r.route().peer() == peer))
    }

    /// How many routes `peer` sent.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn routes_of(&self, peer: PeerId) -> usize {
        slots!(self, s => s.iter().filter(|r| r.route().peer() == peer).count())
    }

    /// The index of a stale route `peer` sent (RFC 4724 §4.2), whichever
    /// its identifier.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position_stale(&self, peer: PeerId) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| {
            let r = r.route();
            r.is_stale() && r.peer() == peer
        }))
    }

    /// Mark every route `peer` sent as stale, or no longer stale. How many
    /// there were.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn set_stale(&mut self, peer: PeerId, stale: bool) -> usize {
        slots_mut!(self, s => s.iter_mut().filter(|r| r.route().peer() == peer).map(|r| r.route_mut().set_stale(stale)).count())
    }

    /// The routes, whatever form they are in.
    fn into_all(mut self) -> Vec<Whole> {
        slots_mut!(self, s => s
        .iter_mut()
        .map(|r| {
            let (id, at) = (r.id(), r.time());
            (mem::replace(r.route_mut(), Packed::NOTHING), id, at)
        })
        .collect())
    }

    /// Whether there is room for when each route last changed.
    ///
    /// Time: O(1).
    fn is_timed(&self) -> bool {
        match self {
            Destination::One(r) => r.at != 0,
            _ => matches!(self.slots(), Slots::ManyTimed(_) | Slots::PathsTimed(_)),
        }
    }

    /// When the route at `i` last changed, zero if that is not kept.
    ///
    /// Time: O(1).
    pub(crate) fn at(&self, i: usize) -> u32 {
        slots!(self, s => s[i].time())
    }

    /// The route at `i` last changed at `at`.
    ///
    /// Time: O(1), and O(k) the first time, k the routes to the destination.
    pub(crate) fn set_at(&mut self, i: usize, at: u32) {
        if matches!(self.slots(), Slots::Many(_) | Slots::Paths(_)) {
            let ranked = self.ranked();
            *self = Destination::of(mem::take(self).into_all(), ranked, true);
        }
        slots_mut!(self, s => s[i].set_at(at));
    }

    /// Keep no longer when its routes last changed.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn forget_times(&mut self) {
        if self.is_timed() {
            let ranked = self.ranked();
            let mut all = mem::take(self).into_all();
            for (.., at) in &mut all {
                *at = 0;
            }
            *self = Destination::of(all, ranked, false);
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

    /// [`Destination::push`] of a route with when it last changed.
    ///
    /// Time: O(k), k the routes to the destination.
    fn push_whole(&mut self, new: Whole) {
        let i = if new.0.is_held() {
            self.len()
        } else {
            self.candidates()
        };
        let (plain, timed) = (new.1 == 0, new.2 != 0);
        // Behind the first it is not known to change which is the best without that. A second
        // one is the one other.
        let ranked = i > 0 && self.ranked();
        match self.slots() {
            Slots::Many([]) => {
                *self = Destination::single(new.0, new.1);
                if timed {
                    self.set_at(0, new.2);
                }
            }
            Slots::ManyTimed([first]) if plain => {
                let timed = timed || first.at != 0;
                if let Destination::One(first) = mem::take(self) {
                    let mut two = [(first.of, 0, first.at), new];
                    if i == 0 {
                        two.reverse();
                    }
                    *self = if timed {
                        Destination::several::<Timed<Packed>>(2, two, ranked)
                    } else {
                        Destination::several::<Packed>(2, two, ranked)
                    };
                }
            }
            Slots::Many(_) if plain && !timed => self.insert::<Packed>(i, new, ranked),
            Slots::ManyTimed([_, _, ..]) if plain => self.insert::<Timed<Packed>>(i, new, ranked),
            Slots::Paths(_) if !timed => self.insert::<PathRoute>(i, new, ranked),
            Slots::PathsTimed(_) => self.insert::<Timed<PathRoute>>(i, new, ranked),
            // What it has no room for.
            _ => {
                let timed = timed || self.is_timed();
                let mut all = mem::take(self).into_all();
                all.reserve_exact(1);
                all.insert(i, new);
                *self = Destination::of(all, ranked, timed);
            }
        }
    }

    /// Remove the route at `i`, keeping the order of the others.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn remove(&mut self, i: usize) -> Packed {
        // One further back that goes may have held another back, by its MED alone.
        let meds = (self.iter().enumerate()).any(|(j, (r, _))| j != i && r.has_med());
        self.remove_where(i, meds)
    }

    /// [`Destination::remove`] where it is known whether a MED may make a
    /// difference here, `meds`.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn remove_where(&mut self, i: usize, meds: bool) -> Packed {
        let ranked = self.ranked() && i > 1 && !meds;
        match self.slots() {
            Slots::ManyTimed([_]) => {
                let one = mem::replace(self.route_mut(0), Packed::NOTHING);
                *self = Destination::Empty;
                one
            }
            Slots::Many(_) => self.take_out::<Packed>(i, ranked),
            Slots::ManyTimed(_) => self.take_out::<Timed<Packed>>(i, ranked),
            // It may be that none of the others has a Path Identifier.
            Slots::Paths(_) | Slots::PathsTimed(_) => {
                let timed = self.is_timed();
                let mut all = mem::take(self).into_all();
                let gone = all.remove(i).0;
                *self = Destination::of(all, ranked, timed);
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
            if i < 2 {
                self.set_ranked(false);
            }
            return mem::replace(self.route_mut(i), route);
        }
        let (id, at) = (self.id(i), self.at(i));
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
    }

    /// Put the candidate at `i`, which beats the best, before it: it is now the
    /// second.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn overtake(&mut self, i: usize) {
        slots_mut!(self, s => s[..=i].rotate_right(1));
        self.refresh_first();
        self.set_ranked(true);
    }

    /// Put the candidate at `i` second, as the best but for the first.
    ///
    /// Time: O(1).
    pub(crate) fn rank_second(&mut self, i: usize) {
        slots_mut!(self, s => s.swap(1, i));
        self.set_ranked(true);
    }

    /// Whether it has several routes, none with a Path Identifier.
    ///
    /// Time: O(1).
    pub(crate) fn is_plain(&self) -> bool {
        self.head().is_some() && matches!(self.slots(), Slots::Many(_) | Slots::ManyTimed(_))
    }

    /// Whether the second candidate is the best without the first, or there is
    /// no second. Never known of routes with Path Identifiers.
    ///
    /// Time: O(1).
    pub(crate) fn ranked(&self) -> bool {
        self.head().is_none_or(|h| h.ranked)
    }

    /// Say whether it is.
    ///
    /// Time: O(1).
    pub(crate) fn set_ranked(&mut self, now: bool) {
        let plain = self.is_plain();
        if let Some(head) = self.head_mut() {
            head.ranked = now && plain;
        }
    }

    /// The peer of the first route, the best if any is a candidate: without a
    /// look at the routes of a destination that has several.
    ///
    /// Time: O(1).
    pub(crate) fn first_peer(&self) -> PeerId {
        match self {
            Destination::One(r) => r.of.peer(),
            _ => self.head().map_or(NOBODY, |h| h.first),
        }
    }

    fn refresh_first(&mut self) {
        let first = slots!(self, s => first_of(s));
        if let Some(head) = self.head_mut() {
            head.first = first;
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
        self.set_ranked(false);
    }
}

// A full table holds one of these for each destination, and a `Packed` for each
// route: another eight octets are another ten megabytes or more, and are to be a
// decision. Beside the pointer to several routes there is room for how many they are,
// whose is the first and whether the next best is known, what a peer that goes asks of
// each. Path Identifiers cost the routes of peers that send none nothing.
const _: () = assert!(size_of::<Destination>() == 16);
const _: () = assert!(size_of::<PathRoute>() == 12);
const _: () = assert!(size_of::<Timed<Packed>>() == 12);

/// One family's destinations.
pub(crate) type Table = PrefixMap<Destination>;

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

    fn peers(d: &Destination) -> Vec<u16> {
        d.iter().map(|(r, _)| r.peer().0).collect()
    }

    fn ids(d: &Destination) -> Vec<(u16, u32)> {
        d.iter().map(|(r, id)| (r.peer().0, id)).collect()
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
    fn one_route_inline_more_in_an_array() {
        let mut d = Destination::default();
        assert!(d.is_empty());
        assert!(d.best().is_none());
        d.push(kept(1), 0);
        assert!(matches!(d, Destination::One(_)));
        d.push(kept(2), 0);
        d.push(kept(3), 0);
        assert_eq!(peers(&d), vec![1, 2, 3]);
        assert!(matches!(d, Destination::Many3 { .. }));
        assert_eq!(d.position(PeerId(3), 0), Some(2));
        assert_eq!(d.position(PeerId(9), 0), None);
        d.promote(2);
        assert_eq!(d.best().unwrap().peer(), PeerId(3));
        assert_eq!(d.remove(0).peer(), PeerId(3));
        assert_eq!(d.len(), 2);
        d.remove(0);
        assert!(matches!(d, Destination::One(_)), "back inline");
        d.remove(0);
        assert!(d.is_empty());
        d.push(kept(4), 0);
        assert!(matches!(d, Destination::One(_)));
    }

    #[test]
    fn any_number_of_routes_takes_no_more_than_a_slice_of_them() {
        // Whether they have Path Identifiers, whether their times are kept, and an octet
        // count of a slot.
        for (id, timed, octets) in [(0, false, 8), (0, true, 12), (7, false, 12), (7, true, 16)] {
            let mut d = Destination::default();
            let mut model = Vec::new();
            let check = |d: &Destination, model: &[u16], kept: usize| {
                let n = model.len();
                assert_eq!(peers(d), model);
                assert_eq!(d.len(), n);
                if n > 0 {
                    assert_eq!(d.first_peer(), PeerId(model[0]));
                }
                for (i, peer) in model.iter().enumerate() {
                    let at = if timed { u32::from(*peer) + 1 } else { 0 };
                    assert_eq!((d.id(i), d.at(i)), (id, at));
                }
                let slice = if n == 1 && id == 0 {
                    0
                } else {
                    block(n * octets)
                };
                if n * octets <= 520 {
                    let ours = d.heap_bytes();
                    assert!(ours == 0 || block(ours) <= slice + kept, "{n}");
                } else {
                    // The slice, and its length beside the pointer to it.
                    assert_eq!(d.heap_bytes(), n * octets + 16);
                }
            };
            for peer in 0..80 {
                d.push(kept(peer), id);
                model.push(peer);
                if timed {
                    d.set_at(model.len() - 1, u32::from(peer) + 1);
                }
                check(&d, &model, 0);
                let last = model.len() - 1;
                if peer % 3 == 0 {
                    d.promote(last);
                    model.swap(0, last);
                    check(&d, &model, 0);
                }
            }
            for step in 0.. {
                let i = step * 7 % model.len();
                assert_eq!(d.remove(i).peer(), PeerId(model.remove(i)));
                check(&d, &model, 16);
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
        let mut d = Destination::default();
        d.push(held(1), 0);
        // Only a held route: no best.
        assert!(d.best().is_none());
        assert_eq!(d.candidates(), 0);
        d.push(kept(2), 0);
        d.push(held(3), 0);
        d.push(kept(4), 0);
        assert_eq!(peers(&d), vec![2, 4, 1, 3]);
        assert_eq!(d.candidates(), 2);
        assert_eq!(d.best().unwrap().peer(), PeerId(2));
        // A candidate that becomes held moves behind the candidates, and
        // back.
        let old = d.replace(0, held(2));
        assert!(!old.is_held());
        assert_eq!(peers(&d), vec![4, 1, 3, 2]);
        d.replace(3, kept(2));
        assert_eq!(peers(&d), vec![4, 2, 1, 3]);
        assert_eq!(d.remove(1).peer(), PeerId(2));
        assert_eq!(peers(&d), vec![4, 1, 3]);
    }

    #[test]
    fn a_path_identifier_other_than_zero_makes_a_destination_of_paths() {
        // RFC 7911 §2: a path is told apart by its prefix and identifier,
        // so a peer may have several routes here.
        let mut d = Destination::default();
        d.push(kept(1), 0);
        assert!(matches!(d, Destination::One(_)));
        d.push(kept(2), 0);
        assert!(matches!(d.slots(), Slots::Many(_)));
        // Peer 2 sends a second path, with identifier 7.
        assert_eq!(d.position(PeerId(2), 7), None);
        d.push(kept(2), 7);
        assert!(matches!(d.slots(), Slots::Paths(_)));
        assert_eq!(ids(&d), vec![(1, 0), (2, 0), (2, 7)]);
        assert_eq!(d.position(PeerId(2), 0), Some(1));
        assert_eq!(d.position(PeerId(2), 7), Some(2));
        assert_eq!(d.position(PeerId(2), 8), None);
        assert_eq!(d.position_of_peer(PeerId(2)), Some(1));
        // Held routes go last, whatever their identifier.
        d.push(held(3), 4);
        d.push(kept(3), 5);
        assert_eq!(ids(&d), vec![(1, 0), (2, 0), (2, 7), (3, 5), (3, 4)]);
        assert_eq!(d.candidates(), 4);
        // Promotion moves a route with its identifier.
        d.promote(2);
        assert_eq!(ids(&d), vec![(2, 7), (2, 0), (1, 0), (3, 5), (3, 4)]);
        assert_eq!(d.best().unwrap().peer(), PeerId(2));
        assert_eq!(d.id(0), 7);
        // A replacement keeps the identifier, also across held and not.
        let old = d.replace(1, held(2));
        assert!(!old.is_held());
        assert_eq!(ids(&d), vec![(2, 7), (1, 0), (3, 5), (3, 4), (2, 0)]);
        d.replace(3, kept(3));
        assert_eq!(ids(&d), vec![(2, 7), (1, 0), (3, 5), (3, 4), (2, 0)]);
        d.sort_candidates_first();
        assert_eq!(d.candidates(), 4);
        // Removing the routes with identifiers takes the destination back
        // to its plain form, with whatever is left.
        assert_eq!(d.remove(0).peer(), PeerId(2));
        assert_eq!(d.remove(1).peer(), PeerId(3));
        assert!(matches!(d.slots(), Slots::Paths(_)), "(3, 4) is still here");
        assert_eq!(d.remove(1).peer(), PeerId(3));
        assert_eq!(ids(&d), vec![(1, 0), (2, 0)]);
        assert!(matches!(d.slots(), Slots::Many(_)));
        d.remove(0);
        assert!(matches!(d, Destination::One(_)));
    }

    #[test]
    fn a_first_route_with_an_identifier_is_a_destination_of_paths() {
        let mut d = Destination::default();
        d.push(kept(1), 3);
        assert!(matches!(d.slots(), Slots::Paths([_])));
        assert_eq!(d.position(PeerId(1), 3), Some(0));
        assert_eq!(d.position(PeerId(1), 0), None);
        assert_eq!(d.remove(0).peer(), PeerId(1));
        assert!(d.is_empty());
        // Identifier zero from an ADD-PATH peer is a plain route.
        d.push(kept(1), 0);
        assert!(matches!(d, Destination::One(_)));
        assert_eq!(d.position(PeerId(1), 0), Some(0));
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
            1 => Just(Done::Sort),
            4 => (any::<usize>(), 1u32..100).prop_map(|(i, at)| Done::Changed(i, at)),
        ]
    }

    proptest! {
        /// Each time stays with its route, and nothing else differs from a destination without.
        #[test]
        fn a_time_goes_where_its_route_goes(steps in prop::collection::vec(done(), 0..40)) {
            let (mut plain, mut timed) = (Destination::default(), Destination::default());
            let mut times = std::collections::BTreeMap::new();
            let one = |peer, is_held: bool| if is_held { held(peer) } else { kept(peer) };
            for step in steps {
                let n = plain.len();
                let candidates = plain.candidates();
                let both = [&mut plain, &mut timed];
                match step {
                    Done::Push { peer, id, held } => {
                        if both[0].position(PeerId(peer), id).is_none() {
                            for d in both {
                                d.push(one(peer, held), id);
                            }
                            times.insert((peer, id), 0);
                        }
                    }
                    Done::Remove(i) if n > 0 => {
                        times.remove(&ids(both[0])[i % n]);
                        let gone = both.map(|d| d.remove(i % n).peer());
                        prop_assert_eq!(gone[0], gone[1]);
                    }
                    Done::Replace(i, held) if n > 0 => {
                        let (peer, _) = ids(both[0])[i % n];
                        let old = both.map(|d| d.replace(i % n, one(peer, held)).peer());
                        prop_assert_eq!(old, [PeerId(peer); 2]);
                    }
                    Done::Promote(i) if candidates > 0 => {
                        for d in both {
                            d.promote(i % candidates);
                        }
                    }
                    Done::Overtake(i) if candidates > 1 => {
                        for d in both {
                            d.overtake(1 + i % (candidates - 1));
                        }
                    }
                    Done::Second(i) if candidates > 1 => {
                        for d in both {
                            d.rank_second(1 + i % (candidates - 1));
                        }
                    }
                    Done::Sort => {
                        both.into_iter().for_each(Destination::sort_candidates_first);
                    }
                    Done::Changed(i, at) if n > 0 => {
                        times.insert(ids(&plain)[i % n], at);
                        timed.set_at(i % n, at);
                    }
                    _ => {}
                }
                prop_assert_eq!(ids(&plain), ids(&timed));
                prop_assert_eq!(plain.ranked(), timed.ranked());
                prop_assert_eq!(plain.first_peer(), timed.first_peer());
                prop_assert_eq!(plain.candidates(), timed.candidates());
                prop_assert_eq!(plain.is_plain(), timed.is_plain());
                for (i, whose) in ids(&timed).iter().enumerate() {
                    prop_assert_eq!(timed.at(i), times[whose]);
                    prop_assert_eq!(plain.at(i), 0);
                }
            }
            timed.forget_times();
            prop_assert_eq!(ids(&plain), ids(&timed));
            prop_assert_eq!(plain.ranked(), timed.ranked());
            prop_assert_eq!(plain.is_timed(), timed.is_timed());
        }
    }
}
