//! How the RIB holds routes. A full table has a million destinations or
//! more, so what one costs is what the RIB costs: a destination is 24
//! octets in its table, with its first route inline and no allocation of
//! its own until a second peer sends a route to it, and a route is 8
//! ([`Packed`]).

use std::collections::BTreeMap;
use std::mem;
use std::net::IpAddr;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::Arc;

use bgpfc_rpki::{AspaState, RovState};
use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::types::AddressFamily;

use crate::Held;
use crate::attr_set::AttrSet;
use crate::nexthop::Target;
use crate::pool::{AttrPool, Packed};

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

    /// Seven bits of a next hop.
    fn tag(addr: IpAddr) -> u8 {
        let octets = match addr {
            IpAddr::V4(a) => a.octets(),
            IpAddr::V6(a) => {
                let o = a.octets();
                [o[7], o[13], o[14], o[15]]
            }
        };
        octets.iter().fold(0, |t: u8, o| t.rotate_left(3) ^ o) & !Hint::MED
    }

    /// Whether the route has a MED that another route's can be lower than.
    ///
    /// Time: O(1).
    pub(crate) fn has_med(self) -> bool {
        self.0 & Hint::MED != 0
    }

    /// What it says of the next hop, in seven bits.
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

/// What a destination holds a route as: a [`Packed`], where the identifier
/// is zero, or a [`PathRoute`].
pub(crate) trait Member {
    fn route(&self) -> &Packed;
    fn route_mut(&mut self) -> &mut Packed;
    /// The Path Identifier, zero for a route sent without one.
    fn id(&self) -> u32;
}

impl Member for Packed {
    fn route(&self) -> &Packed {
        self
    }
    fn route_mut(&mut self) -> &mut Packed {
        self
    }
    fn id(&self) -> u32 {
        0
    }
}

impl Member for PathRoute {
    fn route(&self) -> &Packed {
        &self.route
    }
    fn route_mut(&mut self) -> &mut Packed {
        &mut self.route
    }
    fn id(&self) -> u32 {
        self.id
    }
}

/// Run `$body` with `$s` bound to the slots of `$dest`, whichever variant.
macro_rules! slots {
    ($dest:expr, $s:ident => $body:expr) => {
        match $dest {
            Destination::One(r) => {
                let $s = std::slice::from_ref(r);
                $body
            }
            Destination::Many { routes, .. } => {
                let $s = &routes[..];
                $body
            }
            Destination::Paths(v) => {
                let $s = &v[..];
                $body
            }
        }
    };
}

/// As [`slots!`], mutably.
macro_rules! slots_mut {
    ($dest:expr, $s:ident => $body:expr) => {
        match $dest {
            Destination::One(r) => {
                let $s = std::slice::from_mut(r);
                $body
            }
            Destination::Many { routes, .. } => {
                let $s = &mut routes[..];
                $body
            }
            Destination::Paths(v) => {
                let $s = &mut v[..];
                $body
            }
        }
    };
}

/// Every route to one destination: the candidates first, the best of them
/// first of all (Phase 2 moves it there), then the routes held for their
/// validation state or their next hop (see [`Held`]). One route is held
/// inline; more go in a boxed slice sized exactly.
///
/// A route is told apart by its peer and its Path Identifier (RFC 7911
/// §2: "the combination of the address prefix and the Path Identifier").
/// A peer without ADD-PATH has one route per destination, with identifier
/// zero, and its destinations are `One` or `Many` as before. Only when a
/// peer sends a route with an identifier other than zero does the
/// destination become `Paths`, which holds each route beside its
/// identifier; it goes back to the plain form once every identifier is
/// zero again.
#[derive(Debug)]
pub(crate) enum Destination {
    /// One route, the common case.
    One(Packed),
    /// Two or more, or none while the destination is being removed.
    ///
    /// Beside them is what a peer that goes leaves to ask of a million
    /// destinations, so that it is asked here and not where the routes are.
    Many {
        /// The routes.
        routes: Box<[Packed]>,
        /// The peer of the first; [`NOBODY`] while there is none.
        first: PeerId,
        /// The second candidate is the best of those but the first, so the
        /// best once that goes, or there is none.
        ranked: bool,
    },
    /// Routes with Path Identifiers, at least one of them not zero.
    Paths(Box<[PathRoute]>),
}

/// No peer's slot.
const NOBODY: PeerId = PeerId(u16::MAX);

impl Destination {
    /// A destination of several routes, or none.
    fn many(routes: Vec<Packed>, ranked: bool) -> Destination {
        Destination::Many {
            first: routes.first().map_or(NOBODY, Packed::peer),
            ranked,
            routes: routes.into_boxed_slice(),
        }
    }

    /// A destination of one route, which `id` is the Path Identifier of.
    ///
    /// Time: O(1).
    pub(crate) fn single(route: Packed, id: u32) -> Destination {
        if id == 0 {
            Destination::One(route)
        } else {
            Destination::Paths(Box::new([PathRoute { route, id }]))
        }
    }

    /// How many routes the destination holds.
    ///
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        match self {
            Destination::One(_) => 1,
            Destination::Many { routes, .. } => routes.len(),
            Destination::Paths(v) => v.len(),
        }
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
        let (one, many, paths): (Option<&Packed>, &[Packed], &[PathRoute]) = match self {
            Destination::One(r) => (Some(r), &[], &[]),
            Destination::Many { routes, .. } => (None, routes, &[]),
            Destination::Paths(v) => (None, &[], v),
        };
        one.into_iter()
            .map(|r| (r, 0))
            .chain(many.iter().map(|r| (r, 0)))
            .chain(paths.iter().map(|p| (&p.route, p.id)))
    }

    /// The best route, if any: the first, unless that is held, which only
    /// happens when every route is.
    ///
    /// Time: O(1).
    pub(crate) fn best(&self) -> Option<&Packed> {
        // One match, as `routes().first()` was before identifiers: this is
        // called for every route that comes and goes.
        let first = match self {
            Destination::One(r) => Some(r),
            Destination::Many { routes, .. } => routes.first(),
            Destination::Paths(v) => v.first().map(|p| &p.route),
        };
        first.filter(|r| !r.is_held())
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

    /// The index of the route `peer` sent with Path Identifier `id` (zero
    /// for a peer that sends none).
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position(&self, peer: PeerId, id: u32) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| r.route().peer() == peer && r.id() == id))
    }

    /// The index of a route `peer` sent, whichever its identifier.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn position_of_peer(&self, peer: PeerId) -> Option<usize> {
        slots!(self, s => s.iter().position(|r| r.route().peer() == peer))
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

    /// The routes as slots with identifiers, whatever form they are in.
    fn into_paths(self) -> Vec<PathRoute> {
        match self {
            Destination::One(route) => vec![PathRoute { route, id: 0 }],
            Destination::Many { routes, .. } => routes
                .into_vec()
                .into_iter()
                .map(|route| PathRoute { route, id: 0 })
                .collect(),
            Destination::Paths(v) => v.into_vec(),
        }
    }

    /// A destination of `v`, in the plain form when no route has an
    /// identifier.
    fn of_paths(v: Vec<PathRoute>) -> Destination {
        if v.iter().any(|p| p.id != 0) {
            return Destination::Paths(v.into_boxed_slice());
        }
        let mut routes: Vec<Packed> = v.into_iter().map(|p| p.route).collect();
        match routes.len() {
            1 => Destination::One(routes.remove(0)),
            _ => Destination::many(routes, false),
        }
    }

    /// Add a route from a peer that has none here yet with this
    /// identifier: a candidate after the other candidates, a held route at
    /// the end.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn push(&mut self, route: Packed, id: u32) {
        let at = if route.is_held() {
            self.len()
        } else {
            self.candidates()
        };
        match mem::take(self) {
            Destination::Many { routes, .. } if routes.is_empty() => {
                *self = if id == 0 {
                    Destination::One(route)
                } else {
                    Destination::Paths(Box::new([PathRoute { route, id }]))
                };
            }
            Destination::Many { routes, ranked, .. } if id == 0 => {
                // Grow by one: a destination keeps one route per peer, and
                // a Vec's doubling would leave room nothing fills.
                let mut v = routes.into_vec();
                v.reserve_exact(1);
                v.insert(at, route);
                *self = Destination::many(v, ranked && at > 0);
            }
            Destination::One(first) if id == 0 => {
                // Behind the first it is the one other, so the best of them.
                *self = if at == 0 {
                    Destination::many(vec![route, first], false)
                } else {
                    Destination::many(vec![first, route], true)
                };
            }
            // A Path Identifier other than zero, or a destination that
            // has some already.
            other => {
                let mut v = other.into_paths();
                v.reserve_exact(1);
                v.insert(at, PathRoute { route, id });
                *self = Destination::Paths(v.into_boxed_slice());
            }
        }
    }

    /// Remove the route at `i`, keeping the order of the others.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn remove(&mut self, i: usize) -> Packed {
        match mem::take(self) {
            Destination::One(r) => r,
            Destination::Many { routes, ranked, .. } => {
                let mut v = routes.into_vec();
                let r = v.remove(i);
                *self = if v.len() == 1 {
                    // invariant: len is 1.
                    Destination::One(v.pop().unwrap())
                } else {
                    // One further back that goes may have held another back,
                    // by its MED alone.
                    let ranked = ranked && i > 1 && !v.iter().any(Packed::has_med);
                    Destination::many(v, ranked)
                };
                r
            }
            Destination::Paths(v) => {
                let mut v = v.into_vec();
                let p = v.remove(i);
                *self = Destination::of_paths(v);
                p.route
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
        let id = self.id(i);
        let old = self.remove(i);
        self.push(route, id);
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

    /// Whether the second candidate is the best without the first, or there is
    /// no second. Never known of routes with Path Identifiers.
    ///
    /// Time: O(1).
    pub(crate) fn ranked(&self) -> bool {
        match self {
            Destination::One(_) => true,
            Destination::Many { ranked, .. } => *ranked,
            Destination::Paths(_) => false,
        }
    }

    /// Say whether it is.
    ///
    /// Time: O(1).
    pub(crate) fn set_ranked(&mut self, now: bool) {
        if let Destination::Many { ranked, .. } = self {
            *ranked = now;
        }
    }

    /// The peer of the first route, the best if any is a candidate: without a
    /// look at the routes of a destination that has several, but where they
    /// have Path Identifiers.
    ///
    /// Time: O(1).
    pub(crate) fn first_peer(&self) -> PeerId {
        match self {
            Destination::One(r) => r.peer(),
            Destination::Many { first, .. } => *first,
            Destination::Paths(v) => v.first().map_or(NOBODY, |p| p.route.peer()),
        }
    }

    fn refresh_first(&mut self) {
        if let Destination::Many { first, routes, .. } = self {
            *first = routes.first().map_or(NOBODY, Packed::peer);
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

    /// Heap octets owned beyond the destination itself.
    ///
    /// Time: O(1).
    #[cfg(feature = "profiling")]
    pub(crate) fn heap_bytes(&self) -> usize {
        match self {
            Destination::One(_) => 0,
            Destination::Many { routes, .. } => routes.len() * size_of::<Packed>(),
            Destination::Paths(v) => v.len() * size_of::<PathRoute>(),
        }
    }
}

impl Default for Destination {
    fn default() -> Self {
        Destination::many(Vec::new(), true)
    }
}

// A full table holds one of these for each destination, and a `Packed` for each
// route: another eight octets are another ten megabytes or more, and are to be a
// decision. Beside the slice of several routes there is room for whose is the
// first and whether the next best is known, what a peer that goes asks of each.
// Path Identifiers cost the routes of peers that send none nothing.
const _: () = assert!(size_of::<Destination>() == 24);
const _: () = assert!(size_of::<PathRoute>() == 12);
const _: () = assert!(size_of::<Ipv4Key>() == 5);
const _: () = assert!(size_of::<Prefix>() == 18);

/// One family's values by prefix, in prefix order. IPv4 prefixes are
/// keyed by a 5-octet [`Ipv4Key`] rather than an 18-octet [`Prefix`]: a
/// full table is mostly B-tree nodes, eleven keys each. A family has one
/// kind of prefix, so one of the two maps stays empty, which costs
/// nothing.
#[derive(Debug)]
pub(crate) struct PrefixMap<V> {
    pub(crate) v4: BTreeMap<Ipv4Key, V>,
    pub(crate) v6: BTreeMap<Prefix, V>,
}

/// One family's destinations.
pub(crate) type Table = PrefixMap<Destination>;

impl<V> Default for PrefixMap<V> {
    fn default() -> Self {
        PrefixMap {
            v4: BTreeMap::new(),
            v6: BTreeMap::new(),
        }
    }
}

impl<V> PrefixMap<V> {
    /// Time: O(1).
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Time: O(1).
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Time: O(log n).
    pub(crate) fn get(&self, prefix: Prefix) -> Option<&V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.get(&k),
            None => self.v6.get(&prefix),
        }
    }

    /// Every entry, in prefix order (IPv4 sorts first).
    ///
    /// Time: O(log n), and each entry O(1).
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Prefix, &V)> {
        self.after(None)
    }

    /// The entries after `from` (all of them for `None`), in prefix order.
    ///
    /// Time: O(log n), and each entry O(1).
    pub(crate) fn after(&self, from: Option<Prefix>) -> impl Iterator<Item = (Prefix, &V)> {
        let (v4, v6) = match from {
            None => (Some(self.v4.range(..)), self.v6.range(..)),
            Some(p) => match Ipv4Key::new(p) {
                Some(k) => (
                    Some(self.v4.range((Excluded(k), Unbounded))),
                    self.v6.range(..),
                ),
                None => (None, self.v6.range((Excluded(p), Unbounded))),
            },
        };
        v4.into_iter()
            .flatten()
            .map(|(k, v)| (k.prefix(), v))
            .chain(v6.map(|(p, v)| (*p, v)))
    }

    /// Time: O(1), and each entry O(1).
    #[cfg(feature = "profiling")]
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.v4.values().chain(self.v6.values())
    }

    /// Time: O(n).
    #[cfg(test)]
    pub(crate) fn into_values(self) -> impl Iterator<Item = V> {
        self.v4.into_values().chain(self.v6.into_values())
    }

    /// Every entry, taken out, in prefix order.
    ///
    /// Time: O(1), and each entry O(1).
    pub(crate) fn into_entries(self) -> impl Iterator<Item = (Prefix, V)> {
        self.v4
            .into_iter()
            .map(|(k, v)| (k.prefix(), v))
            .chain(self.v6)
    }

    /// Time: O(log n).
    pub(crate) fn insert(&mut self, prefix: Prefix, value: V) -> Option<V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.insert(k, value),
            None => self.v6.insert(prefix, value),
        }
    }

    /// Time: O(log n).
    pub(crate) fn remove(&mut self, prefix: Prefix) -> Option<V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.remove(&k),
            None => self.v6.remove(&prefix),
        }
    }

    /// Every entry, mutably, in prefix order.
    ///
    /// Time: O(n), one pass.
    pub(crate) fn for_each_mut(&mut self, mut each: impl FnMut(&mut V)) {
        self.v4.values_mut().for_each(&mut each);
        self.v6.values_mut().for_each(&mut each);
    }

    /// Keep the entries `keep` says to, in prefix order.
    ///
    /// Time: O(n), one pass.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Prefix, &mut V) -> bool) {
        self.v4.retain(|k, v| keep(k.prefix(), v));
        self.v6.retain(|p, v| keep(*p, v));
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
    use std::net::Ipv4Addr;

    use bgpfc_wire::as_path::AsPath;
    use bgpfc_wire::attribute::Origin;
    use bgpfc_wire::mp::NextHop;

    use super::*;
    use crate::attrs::PathAttrs;

    fn route(peer: u16) -> Route {
        Route {
            attrs: Arc::new(AttrSet::from(PathAttrs {
                signed: None,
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
            })),
            received: None,
            peer: PeerId(peer),
            verdicts: Verdicts::new(RovState::Disabled, AspaState::Disabled),
            held: None,
            stale: false,
        }
    }

    /// The route of `peer`, as tables hold it.
    fn kept(peer: u16) -> Packed {
        AttrPool::default().pack(&route(peer))
    }

    fn held(peer: u16) -> Packed {
        AttrPool::default().pack(&Route {
            held: Some(Held::Policy),
            ..route(peer)
        })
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
    fn one_route_inline_more_in_an_exact_slice() {
        let mut d = Destination::default();
        assert!(d.is_empty());
        assert!(d.best().is_none());
        d.push(kept(1), 0);
        assert!(matches!(d, Destination::One(_)));
        d.push(kept(2), 0);
        d.push(kept(3), 0);
        assert_eq!(peers(&d), vec![1, 2, 3]);
        match &d {
            Destination::Many { routes, .. } => assert_eq!(routes.len(), 3),
            _ => panic!("three routes inline"),
        }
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
        assert!(matches!(d, Destination::Many { .. }));
        // Peer 2 sends a second path, with identifier 7.
        assert_eq!(d.position(PeerId(2), 7), None);
        d.push(kept(2), 7);
        assert!(matches!(d, Destination::Paths(_)));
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
        assert!(matches!(d, Destination::Paths(_)), "(3, 4) is still here");
        assert_eq!(d.remove(1).peer(), PeerId(3));
        assert_eq!(ids(&d), vec![(1, 0), (2, 0)]);
        assert!(matches!(d, Destination::Many { .. }));
        d.remove(0);
        assert!(matches!(d, Destination::One(_)));
    }

    #[test]
    fn a_first_route_with_an_identifier_is_a_destination_of_paths() {
        let mut d = Destination::default();
        d.push(kept(1), 3);
        assert!(matches!(&d, Destination::Paths(v) if v.len() == 1));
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
    fn prefix_map_holds_both_kinds_in_prefix_order() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let mut m: PrefixMap<u32> = PrefixMap::default();
        assert!(m.is_empty());
        assert_eq!(m.insert(p("2001:db8::/32"), 1), None);
        assert_eq!(m.insert(p("192.0.2.0/24"), 2), None);
        assert_eq!(m.insert(p("10.0.0.0/8"), 3), None);
        assert_eq!(m.insert(p("10.0.0.0/8"), 4), Some(3));
        assert_eq!(m.insert(p("10.0.0.0/16"), 5), None);
        assert_eq!(m.len(), 4);
        assert_eq!(m.get(p("192.0.2.0/24")), Some(&2));
        assert_eq!(m.get(p("192.0.2.0/25")), None);
        let order: Vec<String> = m.iter().map(|(p, _)| p.to_string()).collect();
        assert_eq!(
            order,
            ["10.0.0.0/8", "10.0.0.0/16", "192.0.2.0/24", "2001:db8::/32"]
        );
        let after = |from: &str| -> Vec<String> {
            m.after(Some(p(from))).map(|(p, _)| p.to_string()).collect()
        };
        assert_eq!(
            after("10.0.0.0/8"),
            ["10.0.0.0/16", "192.0.2.0/24", "2001:db8::/32"]
        );
        assert_eq!(after("192.0.2.0/24"), ["2001:db8::/32"]);
        assert_eq!(after("::/0"), ["2001:db8::/32"]);
        assert_eq!(after("2001:db8::/32"), Vec::<String>::new());
        assert_eq!(m.remove(p("2001:db8::/32")), Some(1));
        m.retain(|p, v| {
            *v += 1;
            p.prefix_len() <= 16
        });
        assert_eq!(m.into_values().collect::<Vec<_>>(), vec![5, 6]);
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
}
