//! Phase 2 of the decision process: choosing the best route to a
//! destination among the eligible ones (RFC 4271 §9.1.2, §9.1.2.2, with
//! the changes of RFC 4456 §9).
//!
//! Route selection is an explicit list of steps, [`ORDER`] (issue #47),
//! applied as RFC 4271 §9.1.2.2 describes it: "The tie-breaking algorithm
//! begins by considering all equally preferable routes to the same
//! destination, and then selects routes to be removed from
//! consideration. The algorithm terminates as soon as only one route
//! remains in consideration. The criteria MUST be applied in the order
//! specified." Each step keeps, of the routes still under consideration,
//! those it prefers:
//!
//! 1. [`Step::Originated`]: a route of our own over any learned one, unless policy gives them
//!    a preference that says otherwise ([`Extra::preference`]), and of several from one source
//!    of ours the first.
//! 2. [`Step::LongLivedStale`]: RFC 9494 §4.4, any other route over one that
//!    is kept, by us or by the neighbor, long after its session ended.
//! 3. [`Step::Validation`], under `enforcement prefer-valid` only: the
//!    validation state the route is used with, Valid over `NotFound` (and
//!    `disabled`) over Invalid.
//! 4. [`Step::PathVerification`], under `aspa deprefer-invalid` only: the
//!    ASPA verdict, any other over Invalid.
//! 5. [`Step::DegreeOfPreference`]: the highest degree of preference
//!    (§9.1.1, §9.1.2), `LOCAL_PREF` or 100. Phase 2 breaks ties among
//!    the routes that share it, so it comes first.
//! 6. [`Step::AccumulatedMetric`]: RFC 7311 §4.1, the routes with an
//!    accumulated IGP metric, and the lowest of it with the cost to the next
//!    hop added.
//! 7. [`Step::AsPathLength`]: §9.1.2.2 a), the shortest `AS_PATH`.
//! 8. [`Step::Origin`]: §9.1.2.2 b), the lowest ORIGIN.
//! 9. [`Step::Med`]: §9.1.2.2 c), the lowest `MULTI_EXIT_DISC` of each
//!    neighboring AS, among the routes still under consideration only: a
//!    route an earlier step removed no longer counts, however low its MED.
//! 10. [`Step::External`]: §9.1.2.2 d), routes received via EBGP over those
//!     received via IBGP.
//! 11. [`Step::InteriorCost`]: §9.1.2.2 e), the lowest interior cost to
//!     `NEXT_HOP`, where the operator says what that is
//!     ([`IgpCost`](crate::nexthop::IgpCost)); else every cost is 0.
//! 12. [`Step::RouterId`]: §9.1.2.2 f), the lowest BGP Identifier, that of
//!     the route's originator where a route reflector says who that is (RFC
//!     4456 §9).
//! 13. [`Step::ClusterList`]: RFC 4456 §9, the shortest `CLUSTER_LIST`.
//! 14. [`Step::PeerAddress`]: §9.1.2.2 g), the lowest peer address.
//!
//! Steps 4 to 12 are the RFCs' own, in their order, applied as written, so
//! that bgpfcd chooses as every BGP speaker of the AS that follows the
//! RFC does (§9.1.2.2: "all the BGP speakers within an autonomous system
//! ... follow the same route selection algorithm").
//!
//! Where the validation state enters (issue #47). RFC 6811 §5 lists
//! "adjusting a route's degree of preference in the selection algorithm
//! based on its validation state" among the policies an operator may
//! configure, and RFC 4271 §9.1.1 lets the local system compute the
//! degree of preference "based on preconfigured policy information". With
//! `prefer-valid` the degree of preference is the pair (validation rank,
//! `LOCAL_PREF`), compared in that order, so the rank is the first step.
//! Below `LOCAL_PREF` it would fail in the case the mode exists for: a
//! forged origin heard from a customer, whose routes have the higher
//! `LOCAL_PREF`, would beat the Valid route from transit. Cisco IOS XE and
//! XR and Nokia SR OS, the implementations with such a step, put it there
//! too. The rank travels to no other speaker (RFC 8097 is not
//! implemented), so internal peers should validate with the same caches
//! or fold the state into `LOCAL_PREF` by policy instead (`match rpki`,
//! `set local-pref`), which does travel.
//!
//! The ASPA verdict comes next, before the degree of preference, for the
//! same reason: a leak heard from a customer or a peer has the higher
//! `LOCAL_PREF`. It comes after the origin, as an Invalid origin is a
//! statement of the prefix's holder by a published standard, and an Invalid
//! path a finding by a draft. Only Invalid counts against a route: Valid
//! and Unknown rank alike (draft-ietf-sidrops-aspa-verification-29 §5.7
//! sets no preference between them), or the few ASes with a record would
//! draw traffic to themselves by having one.
//!
//! §9.1.2 also excludes a route whose `NEXT_HOP` cannot be resolved. That
//! is a filter before Phase 2, not a step of it: such a route is held
//! ([`Held::NextHop`](crate::Held::NextHop), see [`crate::nexthop`]) and
//! never reaches the candidates this module chooses among. A RIB given no
//! kernel table resolves every next hop to itself.

use std::cmp::{Ordering, Reverse};
use std::net::IpAddr;

use bgpfc_rpki::{AspaMode, AspaState, Enforcement, RovState};
use bgpfc_wire::types::{Asn, RouterId};
use bgpfc_wire::update::PeerKind;

use crate::attr_set::AttrSet;
use crate::extra::Extra;
use crate::local::LocalSource;
use crate::nexthop::{UNKNOWN_COST, UNREACHED};
use crate::peer::{AmongEquals, Compares, PeerInfo, is_long_lived_stale};

/// What Phase 2 compares about the peer a route was learned from. It is
/// fixed for the life of a session, so the RIB keeps one per peer rather
/// than a copy per route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbor {
    /// The peer's address.
    pub addr: IpAddr,
    /// Internal or external session.
    pub kind: PeerKind,
    /// The peer's BGP Identifier as an integer.
    pub router_id: u32,
    /// The peer's AS.
    pub remote_as: Asn,
    /// Our own AS that import puts in front of its paths (RFC 7705 §3.3).
    pub prepended: Option<Asn>,
    /// What counts of its routes.
    pub compares: Compares,
}

impl Neighbor {
    /// The decision-process view of a session.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn of(info: &PeerInfo) -> Neighbor {
        Neighbor {
            addr: info.addr,
            kind: info.kind,
            router_id: info.router_id.to_u32(),
            remote_as: info.remote_as,
            prepended: info.prepended_inbound(),
            compares: info.options.compares,
        }
    }

    /// What [`Candidate::neighbor_as`] is for a route of this peer with `attrs`.
    ///
    /// NOTE(interop): an external route without a path has the peer's AS, which RFC 4271
    /// §9.1.2.2 c) calls "the neighbor AS from which the route was received". BIRD has ours
    /// there, and so compares the MEDs of such routes from different ASes.
    ///
    /// Time: as there.
    fn neighbor_as(&self, attrs: &AttrSet) -> Asn {
        if self.compares.all_meds {
            return THE_LOCAL_AS;
        }
        let own = || match self.kind {
            PeerKind::External => self.remote_as,
            PeerKind::Internal | PeerKind::Confederation => THE_LOCAL_AS,
        };
        let first = attrs.first_as();
        if first.is_some() && first == self.prepended {
            let path = attrs.as_path();
            return (path.outside_asns().find(|asn| Some(*asn) != first)).unwrap_or_else(own);
        }
        first.unwrap_or_else(own)
    }

    /// Whether that is the peer's own AS, as it is for nearly every route of an
    /// external peer (RFC 4271 §6.3).
    ///
    /// Time: as [`Candidate::neighbor_as`].
    pub(crate) fn is_neighbor_as(&self, attrs: &AttrSet) -> bool {
        self.kind == PeerKind::External && self.neighbor_as(attrs) == self.remote_as
    }

    /// Whether a route of this peer has the neighboring AS that it would have as
    /// one of `other`.
    ///
    /// Time: O(1).
    pub(crate) fn is_alike(&self, other: &Neighbor) -> bool {
        (self.kind, self.remote_as, self.prepended, self.compares)
            == (other.kind, other.remote_as, other.prepended, other.compares)
    }
}

/// One candidate route for a destination, as Phase 2 sees it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    /// The peer the route came from.
    pub from: Neighbor,
    /// The route's attributes.
    pub attrs: &'a AttrSet,
    /// The validation state the route is used with: the one import
    /// policy set, else the one the lookup gave it (RFC 6811 §3).
    pub rov: RovState,
    /// Its ASPA verdict.
    pub aspa: AspaState,
    /// The Path Identifier the peer sent it with (RFC 7911 §3), zero if the
    /// session has none. Only ever the last tie-break.
    pub path_id: u32,
    /// The interior cost to its next hop ([`crate::nexthop`]), 0 if none is
    /// known.
    pub cost: u32,
}

impl Candidate<'_> {
    /// What it costs to get to its next hop: what the operator says of the neighbor, or else what
    /// was found.
    fn interior(&self) -> u32 {
        self.from.compares.cost.unwrap_or(self.cost)
    }
}

/// What the operator has route selection weigh beside the steps of RFC
/// 4271 §9.1.2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranking {
    /// The `enforcement`, which may rank routes by validation state.
    pub enforcement: Enforcement,
    /// The `aspa` mode, which may put routes with an Invalid path last.
    pub aspa: AspaMode,
}

/// The `enforcement` alone, with ASPA off.
impl From<Enforcement> for Ranking {
    fn from(enforcement: Enforcement) -> Ranking {
        Ranking {
            enforcement,
            aspa: AspaMode::Off,
        }
    }
}

/// The neighboring AS of the routes that begin in our own, whichever
/// Member-AS of a confederation they come from. RFC 5065 §5.3: "If the
/// `AS_PATH` is internal to the local confederation ..., consider the neighbor
/// AS to be the local AS." No AS has the number (RFC 7607).
const THE_LOCAL_AS: Asn = Asn(0);

/// The `LOCAL_PREF` assumed for routes without one (external routes the
/// import policy did not set it on). RFC 4271 §9.1.1 leaves the degree of
/// preference of external routes to local policy; 100 is what BIRD and
/// FRR use.
pub const DEFAULT_LOCAL_PREF: u32 = 100;

impl Candidate<'_> {
    /// Phase 1 degree of preference (RFC 4271 §9.1.1): `LOCAL_PREF` from
    /// internal peers, the policy-set or default value otherwise.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn degree_of_preference(&self) -> u32 {
        self.attrs.local_pref().unwrap_or(DEFAULT_LOCAL_PREF)
    }

    /// The BGP Identifier of the speaker the route came from: the peer, or
    /// the `ORIGINATOR_ID` the route carries (RFC 4456 §9).
    ///
    /// Time: O(1).
    #[must_use]
    pub fn originator(&self) -> u32 {
        self.attrs
            .reflection()
            .and_then(|r| r.originator)
            .map_or(self.from.router_id, RouterId::to_u32)
    }

    /// How many clusters reflected the route (RFC 4456 §9).
    ///
    /// Time: O(1).
    #[must_use]
    pub fn cluster_list_length(&self) -> usize {
        self.attrs.reflection().map_or(0, |r| r.clusters.len())
    }

    /// The neighboring AS the route came through, for MED comparison
    /// (RFC 4271 §9.1.2.2 c): the leftmost AS in `AS_PATH`, else the
    /// peer's own AS (a route the peer originated). An AS of ours that
    /// import put there is none (RFC 7705 §3.3).
    ///
    /// Time: O(1), or O(p), p the ASes of the path, for a neighbor whose AS
    /// import put in front.
    #[must_use]
    pub fn neighbor_as(&self) -> Asn {
        self.from.neighbor_as(self.attrs)
    }
}

/// `AS_PATH` length as RFC 4271 §9.1.2.2 a) counts it: each AS in a
/// sequence is one, a whole `AS_SET` is one, confederation segments
/// are zero.
///
/// Time: O(1).
#[must_use]
pub fn path_length(attrs: &AttrSet) -> usize {
    usize::from(attrs.hop_count())
}

/// One step of route selection, in the order [`ORDER`] applies them
/// (issue #47). Each keeps, of the routes still under consideration, those
/// it prefers, and removes the rest from consideration (RFC 4271
/// §9.1.2.2: "selects routes to be removed from consideration").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The routes of our own ([`crate::local`]) over any learned one. RFC
    /// 4271 §9.4: "A BGP speaker that originates BGP routes assigns the
    /// degree of preference (e.g., according to local configuration) to these
    /// routes".
    ///
    /// NOTE(interop): the highest there is, before every other step, as
    /// FRR's weight and BIRD's preference of static routes have it, so that
    /// nobody else's announcement takes the traffic to a network of ours.
    ///
    /// And the Route Target memberships of our clients over those of others
    /// (RFC 4684 §3.2, [`Marks::preferred`](crate::Marks::preferred)).
    Originated,
    /// RFC 9494 §4.4: a route with the `LLGR_STALE` community "MUST be treated as less
    /// preferred than any other route that is not also least preferred".
    ///
    /// NOTE(interop): §4.3 says so of the neighbors we advertised the capability to; as in
    /// BIRD, the community alone counts here, whoever sent it. Among those of one preference, where policy gives any
    /// ([`Step::Originated`]), as in BIRD.
    LongLivedStale,
    /// With `enforcement prefer-valid` only ([`Step::applies`]): the
    /// highest [`Enforcement::rank`] of the state the route is used with,
    /// Valid over `NotFound` over Invalid, `disabled` ranking as
    /// `NotFound` (RFC 6811 §2). RFC 6811 §5: "adjusting a route's degree
    /// of preference in the selection algorithm based on its validation
    /// state"; the most significant part of the RFC 4271 §9.1.1 degree of
    /// preference (see the module docs).
    Validation,
    /// With `aspa deprefer-invalid` only: the routes whose ASPA verdict is
    /// not Invalid. The same adjustment of the degree of preference, for
    /// the path instead of the origin (issue #79: "The default action on
    /// Invalid should be de-preference, not drop").
    PathVerification,
    /// RFC 4271 §9.1.1, §9.1.2: the highest degree of preference, which is
    /// `LOCAL_PREF`, or [`DEFAULT_LOCAL_PREF`] when unset. Phase 2 breaks
    /// ties among the routes that have it, so it comes first.
    DegreeOfPreference,
    /// RFC 7311 §4.1, "BEFORE any of the tie-breaking procedures": the routes
    /// with an accumulated IGP metric over those without, and of these the
    /// lowest sum of it and the interior cost to the next hop. Without one in
    /// any route the step removes none.
    AccumulatedMetric,
    /// RFC 4271 §9.1.2.2 a): the fewest AS numbers in `AS_PATH`, an
    /// `AS_SET` counting one and confederation segments none (see
    /// [`path_length`]).
    AsPathLength,
    /// RFC 4271 §9.1.2.2 b): the lowest ORIGIN (IGP, then EGP, then
    /// INCOMPLETE).
    Origin,
    /// RFC 4271 §9.1.2.2 c): no route from the same neighboring AS (see
    /// [`Candidate::neighbor_as`]) with a lower `MULTI_EXIT_DISC` among
    /// those still under consideration; a missing one is the lowest, 0.
    Med,
    /// RFC 4271 §9.1.2.2 d): if any route was received via EBGP, those
    /// received via IBGP go.
    External,
    /// RFC 4271 §9.1.2.2 e): the lowest interior cost to `NEXT_HOP`. Without
    /// [`IgpCost::KernelMetric`](crate::nexthop::IgpCost) no cost can be
    /// determined and every one is 0, which §9.1.2.2 e) equates with
    /// skipping the step: "consider all routes to have equal costs".
    /// NOTE(interop): BIRD and FRR fall through likewise when no IGP metric
    /// is known.
    InteriorCost,
    /// RFC 4271 §9.1.2.2 f): the lowest BGP Identifier. RFC 4456 §9: "If a
    /// route carries the `ORIGINATOR_ID` attribute, then in Step f) the
    /// `ORIGINATOR_ID` SHOULD be treated as the BGP Identifier of the BGP
    /// speaker that has advertised the route."
    RouterId,
    /// RFC 4456 §9, "between Steps f) and g)": the shortest
    /// `CLUSTER_LIST`, whose length "is zero if a route does not carry the
    /// `CLUSTER_LIST` attribute".
    ClusterList,
    /// RFC 4271 §9.1.2.2 g): the lowest peer address.
    PeerAddress,
    /// The lowest Path Identifier. RFC 4271 §9.1.2.2 ends at g), and RFC
    /// 7911 adds no step: two paths of one peer are equal to every step
    /// above, so without one more the choice between them would depend on
    /// which arrived first. This local rule keeps the Loc-RIB independent
    /// of arrival order. For a session without ADD-PATH the identifier is
    /// zero.
    PathId,
}

/// The steps of route selection, in the order they apply. RFC 4271
/// §9.1.2.2: "The criteria MUST be applied in the order specified."
/// RFC 4456 §9 puts [`Step::ClusterList`] between two of them.
pub const ORDER: [Step; 15] = [
    Step::Originated,
    Step::LongLivedStale,
    Step::Validation,
    Step::PathVerification,
    Step::DegreeOfPreference,
    Step::AccumulatedMetric,
    Step::AsPathLength,
    Step::Origin,
    Step::Med,
    Step::External,
    Step::InteriorCost,
    Step::RouterId,
    Step::ClusterList,
    Step::PeerAddress,
    Step::PathId,
];

/// How many of [`ORDER`] are preferences, through the interior cost; the
/// others break ties.
const PREFERENCES: usize = 11;

impl Step {
    /// Whether this step takes part in route selection under
    /// `ranking`: every step does, but [`Step::Validation`] only under
    /// [`Enforcement::PreferValid`] ([`Enforcement::ranks`]) and
    /// [`Step::PathVerification`] only under
    /// [`AspaMode::DepreferInvalid`] ([`AspaMode::ranks`]).
    ///
    /// Time: O(1).
    #[must_use]
    pub const fn applies(self, ranking: Ranking) -> bool {
        match self {
            Step::Validation => ranking.enforcement.ranks(),
            Step::PathVerification => ranking.aspa.ranks(),
            _ => true,
        }
    }

    /// How this step judges route `a` against route `b`: `Greater` when it
    /// prefers `a`, `Less` when it prefers `b`, `Equal` when it removes
    /// neither for the other.
    ///
    /// Every step but [`Step::Med`] orders all routes, by a key of each
    /// route. MED orders only the routes of one neighboring AS and finds
    /// routes of two different ones `Equal`, which is not transitive, so
    /// [`best`] applies it as RFC 4271 §9.1.2.2 c) words it: a route goes
    /// when a route still under consideration beats it.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn compare(self, a: &Candidate<'_>, b: &Candidate<'_>) -> Ordering {
        match self {
            // §9.1.2.2 c): "MULTI_EXIT_DISC is only comparable between
            // routes learned from the same neighboring AS".
            Step::Med => match med(b).cmp(&med(a)) {
                Ordering::Equal => Ordering::Equal,
                o if a.neighbor_as() == b.neighbor_as() => o,
                _ => Ordering::Equal,
            },
            _ => self.by_key(Pair(a, b)).unwrap_or(Ordering::Equal),
        }
    }

    /// `with` applied to the key this step orders routes by, the greater
    /// preferred: the one place each step's key is written. `None` for
    /// MED, which does not order routes of different neighboring ASes.
    fn by_key<'a, W: WithKey<'a>>(self, with: W) -> Option<W::Out> {
        Some(match self {
            Step::LongLivedStale => with.key(|c| !is_long_lived_stale(c.from.addr, c.attrs)),
            Step::Originated => with.key(standing),
            Step::Validation => with.key(|c| Enforcement::rank(c.rov)),
            Step::PathVerification => with.key(|c| c.aspa != AspaState::Invalid),
            Step::DegreeOfPreference => with.key(Candidate::degree_of_preference),
            Step::AsPathLength => {
                with.key(|c| Reverse((!c.from.compares.any_length).then(|| path_length(c.attrs))))
            }
            Step::Origin => with.key(|c| Reverse(c.attrs.origin())),
            Step::External => with.key(|c| c.from.kind == PeerKind::External),
            Step::RouterId => with.key(|c| Reverse(c.originator())),
            Step::ClusterList => with.key(|c| Reverse(c.cluster_list_length())),
            Step::AccumulatedMetric => with.key(accumulated),
            Step::PeerAddress => with.key(|c| Reverse(c.from.addr)),
            Step::PathId => with.key(|c| Reverse(c.path_id)),
            // One that does not count is level with that of a connected network.
            Step::InteriorCost => with.key(|c| {
                Reverse(if c.from.compares.any_cost {
                    0
                } else {
                    c.interior()
                })
            }),
            Step::Med => return None,
        })
    }
}

/// Something done with the key a step orders routes by ([`Step::by_key`]).
trait WithKey<'a> {
    type Out;
    fn key<K: Ord>(self, key: impl Fn(&Candidate<'a>) -> K) -> Self::Out;
}

/// Two routes, compared by the key.
struct Pair<'x, 'a>(&'x Candidate<'a>, &'x Candidate<'a>);

impl<'a> WithKey<'a> for Pair<'_, 'a> {
    type Out = Ordering;

    fn key<K: Ord>(self, key: impl Fn(&Candidate<'a>) -> K) -> Ordering {
        key(self.0).cmp(&key(self.1))
    }
}

/// The routes still under consideration, cut down to those with the
/// greatest key.
struct KeepMax<'x, 'w, F>(&'x mut Considered<'w>, &'x F);

impl<'a, F: Fn(usize) -> Candidate<'a>> WithKey<'a> for KeepMax<'_, '_, F> {
    type Out = ();

    fn key<K: Ord>(self, key: impl Fn(&Candidate<'a>) -> K) {
        let KeepMax(considered, candidate) = self;
        considered.keep_max(|i| key(&candidate(i)));
    }
}

/// The preference, whether there is a way to the next hop, whether it goes before others, and of
/// our own its rank, cost and number.
type Standing = (u32, bool, bool, Option<Reverse<(u32, u32, u32)>>);

/// What [`Step::Originated`] orders by. Policy may give a learned route and one of our own the
/// same preference: ours is before it then, and of several of ours from one source, which is
/// where a [`Candidate::path_id`] is from, the one with the lowest [`Extra::rank`], then
/// the nearest, and then the first.
///
/// NOTE(interop): as in BIRD, where nothing that BGP compares counts for a route that is not
/// BGP's.
///
/// A route that needs no way to its next hop has one before another that has none, among those
/// of one preference: as in BIRD, which then goes on as RFC 4271 §9.1.2.1 has it.
fn standing(c: &Candidate<'_>) -> Standing {
    let ours = LocalSource::of(c.from.addr).is_some();
    let extra = c.attrs.extra();
    let own = extra.and_then(|e| e.preference);
    let preference = own.unwrap_or_else(|| Extra::preference_of(ours));
    let cost = extra.and_then(|e| e.cost).unwrap_or(UNKNOWN_COST);
    let rank = extra.map_or(0, |e| e.rank);
    let first = ours.then_some(Reverse((rank, cost, c.path_id)));
    let is_reached = c.cost != UNREACHED;
    (preference, is_reached, c.attrs.is_preferred(), first)
}

/// What [`Step::AccumulatedMetric`] orders by: a route with a metric before
/// one without.
///
/// NOTE(interop): RFC 7311 §4.1 adds the distance to the next hop, and says nothing of one that
/// is 0 or not known. As with BIRD the one counts as 1, which is the least that the metric grows
/// by when the route goes on (§3.4.3, "a non-zero amount"), and the other as more than any.
fn accumulated(c: &Candidate<'_>) -> Option<Reverse<u64>> {
    let metric = c.attrs.aigp()?.metric()?;
    let distance = match c.interior() {
        UNKNOWN_COST.. => u64::MAX,
        cost => cost.max(1).into(),
    };
    Some(Reverse(metric.saturating_add(distance)))
}

/// RFC 4271 §9.1.2.2 c): "If route n has no `MULTI_EXIT_DISC` attribute, the
/// function returns the lowest possible `MULTI_EXIT_DISC` value (i.e., 0)."
fn med(c: &Candidate<'_>) -> u32 {
    c.attrs.med_or_0()
}

/// The index of the best of `n` candidates, or `None` when there is none.
/// `candidate(i)` is the `i`th, for `i` in `0..n`; the RIB keeps routes
/// apart from the peers they name, so it assembles each on demand.
///
/// Every candidate starts under consideration, and each step of [`ORDER`]
/// that applies under `ranking` ([`Step::applies`]) removes from
/// consideration those it does not prefer, until one is
/// left (RFC 4271 §9.1.2.2: "The algorithm terminates as soon as only
/// one route remains in consideration"). After g) more than one is left
/// only of the several paths one peer may send with ADD-PATH (RFC 7911
/// §3), which [`Step::PathId`] tells apart. The outcome does not depend on
/// the order of the candidates.
///
/// Time: O(k), k the routes to the destination, and O(k²) at worst, with a
/// MED on each.
#[must_use]
pub fn best<'a>(
    n: usize,
    candidate: impl Fn(usize) -> Candidate<'a>,
    ranking: Ranking,
) -> Option<usize> {
    #[cfg(feature = "profiling")]
    let _span = {
        bgpfc_prof::metrics::BEST_PATH_RUNS.inc();
        bgpfc_prof::Timer::start(&bgpfc_prof::metrics::BEST_PATH)
    };
    match n {
        0 => None,
        // Most destinations have one route: nothing to compare.
        1 => Some(0),
        // Two routes, the next most common case: a step removes one of
        // them or neither, so the first step that prefers one chooses it.
        2 => {
            let (a, b) = (candidate(0), candidate(1));
            Some(usize::from(beats(&b, &a, ranking)))
        }
        _ => Some(one_pass(n, &candidate, ranking).unwrap_or_else(|| {
            // Two of them have different MEDs.
            eliminate(n, &candidate, ranking)
        })),
    }
}

/// Whether the first step that prefers one of the two prefers `a`.
///
/// Time: O(1).
pub(crate) fn beats(a: &Candidate<'_>, b: &Candidate<'_>, ranking: Ranking) -> bool {
    let decided = (ORDER.iter().filter(|s| s.applies(ranking)))
        .map(|s| s.compare(a, b))
        .find(|o| o.is_ne());
    decided == Some(Ordering::Greater)
}

/// Whether `used`, the best route until now, stays it though `other` [`beats`] it: the operator
/// prefers the older of two external routes that nothing tells apart before the BGP Identifiers.
///
/// Implements: RFC 5004 §3, where "both routes are received from external peers" and step f) would
/// have to decide. Not between two of one Identifier.
///
/// Time: O(1).
pub(crate) fn stays(used: &Candidate<'_>, other: &Candidate<'_>, ranking: Ranking) -> bool {
    let is_older = |c: &Candidate<'_>| c.from.compares.among_equals == AmongEquals::Older;
    (is_older(used) || is_older(other))
        && used.from.kind == PeerKind::External
        && other.from.kind == PeerKind::External
        && used.originator() != other.originator()
        && (ORDER[..PREFERENCES].iter())
            .filter(|s| s.applies(ranking))
            .all(|s| s.compare(used, other).is_eq())
}

/// [`best`] of `n` candidates that all have the same MED, in one pass, or
/// `None` if they have not. O(`n`), where [`eliminate`] looks at each once a
/// step.
///
/// Without [`Step::Med`] every step orders all the routes, so that the steps
/// together do, and the one that beats each before it beats them all.
fn one_pass<'a>(
    n: usize,
    candidate: &impl Fn(usize) -> Candidate<'a>,
    ranking: Ranking,
) -> Option<usize> {
    let mut best = (0, candidate(0));
    let common = med(&best.1);
    for i in 1..n {
        let c = candidate(i);
        if med(&c) != common {
            return None;
        }
        if beats(&c, &best.1, ranking) {
            best = (i, c);
        }
    }
    Some(best.0)
}

/// Whether the best of some routes may be another without `gone`, which was
/// one of them and not the best, though it stays among `left`.
///
/// Every step but MED keeps the routes with the greatest key, which the best
/// one has: a route less changes nothing there. MED alone has a route remove
/// others that would have beaten the best at a later step.
///
/// Time: O(k), k the routes to the destination.
pub(crate) fn held_others_back<'a>(
    gone: &Candidate<'_>,
    mut left: impl Iterator<Item = Candidate<'a>>,
) -> bool {
    let (lowest, asn) = (med(gone), gone.neighbor_as());
    left.any(|c| med(&c) > lowest && c.neighbor_as() == asn)
}

/// [`best`] of `n` candidates, more than one.
fn eliminate<'a>(n: usize, candidate: &impl Fn(usize) -> Candidate<'a>, ranking: Ranking) -> usize {
    // One bit per candidate: a word on the stack for up to 64, the usual
    // case by far (a route per peer), and the heap only beyond.
    let mut inline = [0u64; 1];
    let mut spilled = Vec::new();
    let words: &mut [u64] = if n <= 64 {
        &mut inline
    } else {
        spilled.resize(n.div_ceil(64), 0);
        &mut spilled
    };
    let mut considered = Considered::all(words, n);
    consider(&mut considered, candidate, ranking, &ORDER);
    // invariant: a step never removes every route: what beats a route
    // stays.
    considered.iter().next().unwrap()
}

/// The candidates level with the best through [`Step::InteriorCost`], that
/// is, those only the tie-breaks of RFC 4271 §9.1.2.2 f) and g) and the
/// ones added to them told from it, in the order of these: the best first.
/// They are of one kind, external or internal, and with MED compared only
/// among the routes of one neighboring AS (c) may be of several.
///
/// Time: O(k), k the routes to the destination.
#[must_use]
pub fn level<'a>(
    n: usize,
    candidate: impl Fn(usize) -> Candidate<'a>,
    ranking: Ranking,
) -> Vec<usize> {
    let mut words = vec![0; n.div_ceil(64)];
    let mut considered = Considered::all(&mut words, n);
    let (preferences, ties) = ORDER.split_at(PREFERENCES);
    consider(&mut considered, &candidate, ranking, preferences);
    let mut level: Vec<usize> = considered.iter().collect();
    level.sort_by(|&a, &b| {
        let (a, b) = (candidate(a), candidate(b));
        ties.iter()
            .map(|s| s.compare(&b, &a))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal)
    });
    level
}

/// Run `steps` over the routes under consideration, until one is left.
fn consider<'a>(
    considered: &mut Considered<'_>,
    candidate: &impl Fn(usize) -> Candidate<'a>,
    ranking: Ranking,
    steps: &[Step],
) {
    for step in steps.iter().filter(|s| s.applies(ranking)) {
        if considered.one_left() {
            break;
        }
        match step {
            // §9.1.2.2 c), as written: "for m = all routes still under
            // consideration / for n = all routes still under consideration
            // / if (neighborAS(m) == neighborAS(n)) and (MED(n) < MED(m)) /
            // remove route m from consideration". Removing m as soon as it
            // loses gives the same routes as judging every m against the
            // set before the step: whatever removes m, the route with the
            // lowest MED of m's neighboring AS removes it too, and nothing
            // removes that one.
            Step::Med => considered.retain(|m, considered| {
                let m = candidate(m);
                let (m_med, m_as) = (med(&m), m.neighbor_as());
                !considered.iter().any(|n| {
                    let n = candidate(n);
                    med(&n) < m_med && n.neighbor_as() == m_as
                })
            }),
            _ => {
                step.by_key(KeepMax(considered, candidate));
            }
        }
    }
}

/// The candidates still under consideration, one bit each.
struct Considered<'w> {
    words: &'w mut [u64],
}

impl<'w> Considered<'w> {
    /// The first `n` candidates, `words` holding at least `n` bits.
    fn all(words: &'w mut [u64], n: usize) -> Considered<'w> {
        for (i, word) in words.iter_mut().enumerate() {
            let bits = n.saturating_sub(i * 64);
            *word = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
        }
        Considered { words }
    }

    /// Whether only one is still under consideration: one word has one
    /// bit set, and the others none.
    fn one_left(&self) -> bool {
        let mut set = self.words.iter().filter(|w| **w != 0);
        set.next().is_some_and(|w| w & (w - 1) == 0) && set.next().is_none()
    }

    /// Their indices, in order.
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(w, &word)| {
            let mut bits = word;
            std::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                Some(w * 64 + b)
            })
        })
    }

    /// Remove from consideration each candidate `keep` says no to, asked
    /// in order with the candidates still under consideration then.
    fn retain(&mut self, mut keep: impl FnMut(usize, &Considered<'_>) -> bool) {
        for w in 0..self.words.len() {
            let mut bits = self.words[w];
            while bits != 0 {
                let b = bits.trailing_zeros();
                bits &= bits - 1;
                if !keep(w * 64 + b as usize, self) {
                    self.words[w] &= !(1u64 << b);
                }
            }
        }
    }

    /// Keep those with the greatest `key`, in one pass that asks for the
    /// key of each once: when one beats every candidate kept so far, those
    /// all go.
    fn keep_max<K: Ord>(&mut self, key: impl Fn(usize) -> K) {
        let mut max: Option<K> = None;
        for w in 0..self.words.len() {
            let mut bits = self.words[w];
            while bits != 0 {
                let b = bits.trailing_zeros();
                bits &= bits - 1;
                let k = key(w * 64 + b as usize);
                match max.as_ref().map(|m| k.cmp(m)) {
                    None | Some(Ordering::Greater) => {
                        self.words[..w].fill(0);
                        self.words[w] &= !((1u64 << b) - 1);
                        max = Some(k);
                    }
                    Some(Ordering::Equal) => {}
                    Some(Ordering::Less) => self.words[w] &= !(1u64 << b),
                }
            }
        }
    }
}
