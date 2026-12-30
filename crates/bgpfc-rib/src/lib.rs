//! Adj-RIB-In, Loc-RIB, Adj-RIB-Out and the decision process
//! (AGENTS.md §3, "RIB thread": the only owner of all RIB state, driven
//! by messages, no I/O).
//!
//! Implements: RFC 4271 §3.2 (the three RIBs; the Adj-RIBs-In hold the
//! routes import policy accepts, as received, and those it rejects for
//! their validation state alone), §9.1 (the decision
//! process: Phase 1 degree of preference, Phase 2 route selection,
//! Phase 3 route dissemination), §9.1.2 (AS loop exclusion), §9.1.4
//! (overlapping routes are independent destinations), §9.2 (update
//! generation), §9.2.1.1 (`MinRouteAdvertisementIntervalTimer`, see
//! [`pacing`]), §9.3 (Loc-RIB changes are reported for the FIB), §6.3
//! and RFC 7606 §7.2 (leftmost AS of an external route is the peer's),
//! §6.3 a) (a route whose next hop is our own address is ignored, see
//! [`Output::InvalidNextHop`]);
//! RFC 4760 §3, §5, §7, §8 (each NLRI field with its own next hop,
//! per-family RIBs, family disable, routes taken of the families we
//! advertised and sent of the negotiated ones); RFC 2918 §4 (route refresh
//! re-sends the Adj-RIB-Out); RFC 4271 §3 (a changed import policy is
//! applied to the routes the Adj-RIBs-In kept, and the peer asked again
//! only for those they did not, see [`Rib::reimport`]); RFC 8950 §3–§5 (IPv4 routes with an IPv6
//! next hop, see [`export`]); RFC 4271 §6.7 (a per-family prefix limit
//! that ends the session, see [`Output::PrefixLimitExceeded`]);
//! RFC 7911 §2, §3, §5 (the Adj-RIB-In keeps each path a peer sends under
//! its Path Identifier and every one takes part in the decision process;
//! a peer that takes several paths is sent the `n` best or all of them,
//! each with an identifier of ours, see the private `addpath` module);
//! RFC 6811 §2 (every route received gets its validation state from a
//! lookup, kept as a property of the route; the state never keeps a
//! route out of the Adj-RIB-In: one import policy rejects for its state
//! alone is kept, and one the operator's enforcement rules out is kept
//! and is no candidate, see [`Held`]), §3 (policy sees
//! the validation state and may set the one a route is used with, see
//! [`Policies`] and [`Imported`]), §4 (the affected routes are
//! validated again when the validation source changes, see
//! [`Rib::validation_changed`]), §5 (enforcement: Invalid routes left out
//! of the decision process, or Valid ones preferred before anything else,
//! see [`Rib::set_enforcement`] and [`decision::Step::Validation`]); and,
//! RFC 6811 §2 again, routes not validated yet left out of it only when
//! configured to ([`Rib::set_startup`]); RFC 4271 §9.1.2 and §9.1.2.1
//! (a route whose next hop the kernel's routing table does not resolve is
//! no candidate, and the FIB installs a route through the immediate hop of
//! the kernel route that resolves its next hop, see [`nexthop`] and
//! [`Rib::kernel`]); RFC 9234 §5 (the Only to Customer procedures of a
//! session with a BGP Role: a route leak is not kept, see
//! [`Output::RouteLeak`], and the attribute is added and checked on the way
//! out, see [`otc`] and [`export`]);
//! RFC 4724 §2, §4, §4.1, §4.2 and RFC 8538 §4.1, §9 (the routes of a
//! session that ended gracefully stay as stale ones until the peer sends
//! them again, its End-of-RIB comes or a timer runs out, see
//! [`Rib::peer_retain`]; a Restarting Speaker defers route selection, see
//! [`Rib::defer_selection`]; each initial update ends with the End-of-RIB
//! marker, see [`export::end_of_rib`]); RFC 7313 §4 (a route refresh we
//! make is bracketed by `BoRR` and `EoRR`, see [`Rib::refresh`]; the routes
//! a peer's route refresh does not send again are removed at its `EoRR`,
//! see [`Rib::refresh_begin`]).
//!
//! Time is injected: every call that can send takes `now`, and
//! [`Rib::next_deadline`] and [`Rib::flush`] let the owner release held
//! advertisements when their interval ends.
//!
//! With the `profiling` feature, the work per route is timed into
//! `bgpfc-prof` histograms and the `profiling` module reports the RIB's
//! size and how much its attributes repeat (`docs/PROFILING.md`).
#![forbid(unsafe_code)]

mod addpath;
pub mod aggregate;
pub mod ahead;
pub mod attr_set;
pub mod attrs;
mod backup;
mod behind;
pub mod bgpsec;
pub mod crossing;
mod damping;
pub mod decision;
pub mod edge;
pub mod export;
mod extra;
pub mod fec;
mod few;
mod flows;
mod groups;
pub mod igp;
pub mod join;
mod labels;
pub mod limits;
mod lists;
pub mod local;
mod members;
pub mod memory;
pub mod monitor;
pub mod multipath;
mod names;
pub mod nexthop;
mod numbers;
mod orf;
pub mod otc;
pub mod pacing;
pub mod peer;
mod pool;
mod prefix_map;
#[cfg(feature = "profiling")]
pub mod profiling;
pub mod reflection;
mod refresh;
mod reimport;
mod restart;
mod route_server;
pub mod services;
pub mod shard;
mod shutdown;
mod sids;
mod slab;
mod sorted;
mod store;
#[cfg(test)]
mod tests;
mod third_party;
mod times;
mod validation;
mod walk;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_rpki::NullSource;
use bgpfc_wire::as_path::PathRef;
use bgpfc_wire::community::Community;
use bgpfc_wire::encap::Encap;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::nlri::Codec;
use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::role::Role;
use bgpfc_wire::scope;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::{AddressFamily, Asn, PathId, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};
use bgpfc_wire::vpn::Label;

use crate::ahead::Ahead;
use crate::edge::Edge;
use crate::export::Encoded;
use crate::flows::{Flows, Unicast};
pub use attr_set::AttrSet;
pub use attrs::{Forward, Marks, OriginSaid, PathAttrs};
pub use bgpfc_rpki::{
    AspaMode, AspaSet, AspaState, Enforcement, PathDirection, RouteOrigin, RovState, Startup,
    ValidationSource, VrpSet,
};
pub use damping::{Damped, Damping};
pub use decision::{Candidate, Neighbor, Ranking};
pub use export::{Batch, Source};
pub use extra::Extra;
pub use flows::FlowValidation;
pub use join::Join;
pub use limits::{Counted, LimitReport, Over, PrefixLimit};
pub use monitor::{Change, Watch};
pub use multipath::{Hops, Multipath};
pub use names::Names;
pub use orf::{Cleared, Filtered};
pub use peer::{
    Ases, Compares, EnhancedRefresh, Link, LocalAs, LongLived, Passes, PathLimit, PeerInfo,
    Rejected, RouteServer, ServiceNextHop, SessionOptions, SrDomain,
};
pub use pool::{AttrPool, Common};
pub use reflection::{Reflection, Reflector};
pub use refresh::{RefreshIgnored, RefreshReport};
pub use reimport::Reimport;
pub use restart::{Deferral, PeerRestart, Restart, Retention, StaleEnd, StalePeer};
pub use shard::{Joint, Shard};
pub use third_party::NextHopSelf;
pub use validation::{
    AspaRejudged, Rejudged, Revalidation, RouteStatus, StartupChange, Transition,
};

use addpath::{Sent, Sync};
pub use aggregate::Aggregation;
use aggregate::{Aggregates, Moved, Seen, Summaries};
use limits::{Limits, Past};
use local::Locals;
pub use local::{LocalSource, Network, Origination, OwnMarks};
use nexthop::IgpCost;
use nexthop::{
    Hop, KernelChange, KernelTable, KernelUpdate, NextHopReport, NextHops, NextHopsChanged, Shift,
    Target,
};
use pacing::{Clock, Jitter, Now, Offer, Pace, Pacing, Tick};

use pool::Packed;
use prefix_map::{Key, PrefixMap};
use shutdown::Local;
use store::{Dest, DestMut, FamilyMap, Half, Other, PeerId, Ranked, Route, Table, Verdicts};
use walk::{Before, Walk};

/// What a policy decided about a route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Keep the route with its attributes as they are.
    Accept,
    /// Keep the route with these attributes instead.
    Modified(Box<PathAttrs>),
    /// Drop the route.
    Reject,
}

/// What import policy made of a route (RFC 4271 §9.1.1, RFC 6811 §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    /// Whether the route is a candidate, and with which attributes.
    pub verdict: Verdict,
    /// The validation state policy set, if it set one (RFC 6811 §3: "the
    /// ability to match and set the validation state of routes"): the
    /// route is then used with it in place of the one the lookup gave it,
    /// which it keeps as its own (RFC 6811 §2: "The validation state of
    /// the Route MUST be set to reflect the result of the lookup").
    pub rov: Option<RovState>,
    /// Policy has the route used however it flaps ([`Damping`]).
    pub undamped: bool,
}

/// Why the Adj-RIB-In holds a route that is no candidate for the decision
/// process. RFC 6811 §2: "An implementation MUST NOT exclude a route from
/// the Adj-RIB-In or from consideration in the decision process as a side
/// effect of its validation state, unless explicitly configured to do
/// so": the route stays in the Adj-RIB-In, counted as received, and is
/// used again, with no UPDATE, once its state allows. A route whose next
/// hop does not resolve is kept the same way, and used again once it does
/// (RFC 4271 §9.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// Import policy rejected it with its validation state and accepts it
    /// with another.
    Policy,
    /// Import policy accepted it, but the operator's [`Enforcement`] rules
    /// out the state it is used with (Invalid under `drop-invalid`, RFC
    /// 6811 §5: "rejecting all "invalid" routes").
    Enforcement,
    /// Import policy accepted it, but it has not been validated yet: it is
    /// used with state `disabled`, and the operator's [`Startup::Hold`]
    /// holds such routes until validation data judges them (RFC 6811 §2,
    /// "unless explicitly configured to do so").
    Startup,
    /// Import policy accepted it, but its ASPA verdict is Invalid and the
    /// operator's [`AspaMode::DropInvalid`] rules that out.
    /// draft-ietf-sidrops-aspa-verification-29 §5.7: such a route "MUST be
    /// kept in the Adj-RIB-In for potential future re-evaluation".
    Aspa,
    /// Import policy and the validation rules admit it, but its next hop
    /// does not resolve in the kernel's routing table: RFC 4271 §9.1.2,
    /// "the BGP route MUST be excluded from the Phase 2 decision function"
    /// (see [`nexthop`]). It keeps the attributes import policy gave it,
    /// and is a candidate again, with no UPDATE, once the next hop
    /// resolves.
    NextHop,
    /// As `NextHop`, but the next hop does resolve, through a gateway: the
    /// peer is an external one a hop away, and its routes may have no next
    /// hop but itself and what is on a network of ours (RFC 4271 §6.3 b),
    /// [`SessionOptions::on_link_next_hops`]).
    OffLink,
    /// Import policy and the validation rules admit it, but it has flapped too
    /// much to be used before it has been at rest for a while (RFC 2439).
    Damped,
    /// It is a flow specification that does not pass RFC 8955 §6: the traffic
    /// is not its sender's to filter.
    Flow,
    /// The signatures of its path are not valid (RFC 8205 §5.1), and the operator
    /// has such routes of the neighbor left out.
    Bgpsec,
}

impl Held {
    /// Every one, in the order they are declared.
    pub(crate) const ALL: [Held; 9] = [
        Held::Policy,
        Held::Enforcement,
        Held::Startup,
        Held::Aspa,
        Held::NextHop,
        Held::OffLink,
        Held::Damped,
        Held::Flow,
        Held::Bgpsec,
    ];

    /// The name used in logs and control output: `policy`,
    /// `enforcement`, `startup`, `aspa`, `next-hop`, `off-link`, `damped`,
    /// `flow-validation` or `bgpsec`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Held::Policy => "policy",
            Held::Enforcement => "enforcement",
            Held::Startup => "startup",
            Held::Aspa => "aspa",
            Held::NextHop => "next-hop",
            Held::OffLink => "off-link",
            Held::Damped => "damped",
            Held::Flow => "flow-validation",
            Held::Bgpsec => "bgpsec",
        }
    }
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Verdict> for Imported {
    /// A verdict that sets no validation state.
    fn from(verdict: Verdict) -> Imported {
        Imported {
            verdict,
            rov: None,
            undamped: false,
        }
    }
}

/// Import and export policy as the RIB sees it (RFC 4271 §9.1.1 local
/// policy, §9.1.3 export policy). `peer` is the peer the route came from
/// on import and the peer it is going to on export. `rov` is the route's
/// validation state, which policy must be able to match and set (RFC 6811
/// §3).
pub trait Policies: Send + std::marker::Sync {
    /// Decide whether and how a route held in the Adj-RIB-In becomes a
    /// candidate for the decision process, and with which validation
    /// state it is used. `rov` is the state the lookup gave the route
    /// (RFC 6811 §2).
    fn import(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Imported;

    /// [`Policies::import`] for one of several routes from `peer` with the same `attrs`,
    /// as those of an UPDATE are. `last` says what policy did to the attributes of the one
    /// before, by a number that is its own, and is told what it does to this one's. If that
    /// is the same it need not be done again: `None` stands in place of the verdict, which
    /// is that of the one before. `last` is `None` for what was no change, or none that a
    /// number tells of.
    ///
    /// The default asks [`Policies::import`] for each, which is always correct.
    fn import_next(
        &self,
        (peer, family, prefix): (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
        last: &mut Option<usize>,
    ) -> (Option<Verdict>, Option<RovState>, bool) {
        *last = None;
        let i = self.import(peer, family, prefix, attrs, rov);
        (Some(i.verdict), i.rov, i.undamped)
    }

    /// [`Policies::export_validated`] for one of several routes with the same `attrs` to
    /// `peer`, likewise.
    fn export_next(
        &self,
        (peer, family, prefix): (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        egress: &Egress<'_>,
        last: &mut Option<usize>,
    ) -> Option<Verdict> {
        *last = None;
        Some(self.export_validated(peer, family, prefix, attrs, egress))
    }

    /// Decide whether and how a Loc-RIB route is advertised to `peer`,
    /// before the RFC 4271 §5.1 rewriting for the session. `rov` is the
    /// state the route is used with: the one import policy set, else the
    /// one the lookup gave it.
    fn export(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict;

    /// [`Policies::export`] for policy that asks `egress` for the state of
    /// the route as it leaves (RFC 8893 §3); one that does not is given the
    /// state the route is used with.
    fn export_validated(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        egress: &Egress<'_>,
    ) -> Verdict {
        self.export(peer, family, prefix, attrs, egress.used)
    }

    /// Whether what export policy makes of a route to `peer` can depend on
    /// validation data: if so, new data has the routes it may concern asked
    /// about again. `false`, the default, is right for policy that does not
    /// implement [`Policies::export_validated`].
    fn export_reads_rov(&self, _peer: &PeerInfo) -> bool {
        false
    }

    /// What import policy for `peer` asks of the validation data besides the state that it is
    /// given. If that changes, the routes that it may concern go through the policy again,
    /// those among them that it rejected.
    fn import_checks(&self, _peer: &PeerInfo) -> Checks {
        Checks::default()
    }

    /// Whether export policy to `peer` has paths verified ([`Egress::path`]).
    fn export_checks_paths(&self, _peer: &PeerInfo) -> bool {
        false
    }

    /// What [`Policies::for_kernel`], [`Policies::crosses`] and [`Policies::for_igp`] ask of the
    /// validation data itself: their answers may be others once that changes.
    fn kernel_checks(&self) -> Checks {
        Checks::default()
    }

    /// What there is to validate with from now on, for policy that asks more of it than the
    /// state that it is given.
    fn checks_with(&self, _source: &Arc<dyn ValidationSource>) {}

    /// Whether and how the best route to `prefix`, which is `from` that peer and used with
    /// the state `rov`, goes to the kernel. The default has all of them go as they are.
    fn for_kernel(
        &self,
        _from: IpAddr,
        _family: AddressFamily,
        _prefix: Prefix,
        _attrs: &AttrSet,
        _rov: RovState,
    ) -> ForKernel {
        ForKernel::AsItIs
    }

    /// Whether [`Policies::for_kernel`] ever says anything but [`ForKernel::AsItIs`]:
    /// `false` spares asking it.
    fn filters_kernel(&self) -> bool {
        false
    }

    /// Whether it asks where routes go, for [`Policies::goes`] to say.
    fn asks_ways(&self) -> bool {
        false
    }

    /// The route that comes next goes to `gateway`, if there is a router on the way, over
    /// `interface`, if it goes anywhere.
    fn goes(&self, _gateway: Option<IpAddr>, _interface: Option<&str>) {}

    /// The route that comes next is to the destination that `key` names in `family`, which is no
    /// IP prefix ([`Names`]): what policy is given as its prefix is only the one in it.
    fn names(&self, _family: AddressFamily, _key: &[u8]) {}

    /// How many IGPs there are that tell others of routes which are not their own.
    fn igps(&self) -> usize {
        0
    }

    /// Whether and how the one in the place `igp` among them tells of the best route to a
    /// destination, which is `from` that peer and used with the state `rov`.
    fn for_igp(
        &self,
        _igp: usize,
        _from: IpAddr,
        _to: (AddressFamily, Prefix),
        _attrs: &AttrSet,
        _rov: RovState,
    ) -> Option<igp::Told> {
        None
    }

    /// Whether and how the best route to a destination, which is `from` that peer and used with
    /// the state `rov`, goes through the protocol with the number `source` to another table
    /// ([`crossing::Crossing`]).
    fn crosses(
        &self,
        _source: u16,
        _from: IpAddr,
        _to: (AddressFamily, Prefix),
        _attrs: &AttrSet,
        _rov: RovState,
    ) -> Verdict {
        Verdict::Accept
    }

    /// Of a configuration that announces the networks of interfaces: which of its sources
    /// takes the network `prefix` that the interface `name` has the address `addr` in, if one
    /// does ([`Extra::source`]). The interface has a carrier, or `is_lit` is `false`.
    fn direct(&self, _prefix: Prefix, _addr: IpAddr, _name: &str, _is_lit: bool) -> Option<u16> {
        None
    }

    /// Whether what they say goes as it does in BIRD, where that differs from what bgpfc has
    /// for its own language: export policy can change every attribute of a reflected route
    /// (RFC 4456 §10 "SHOULD NOT"), and the well-known communities of our own routes are for
    /// the neighbors alone.
    fn as_in_bird(&self) -> bool {
        false
    }

    /// Whether export policy makes the same of every route for `a` as for `b`, two
    /// peers whose sessions differ in the address and the AS of the peer alone, so
    /// that it needs to be asked once for both. `false`, the default, is always
    /// correct.
    fn exports_alike(&self, _a: &PeerInfo, _b: &PeerInfo) -> bool {
        false
    }

    /// Whether import policy for a neighbor may do something else with a route once its
    /// validation state is `b` where it was `a`. `false` spares asking it again.
    fn import_tells_apart(&self, peer: &PeerInfo, a: RovState, b: RovState) -> bool {
        a != b && self.import_reads_rov(peer)
    }

    /// Whether what [`Policies::import`] makes of a route from `peer` can
    /// depend on its `rov` argument. When it cannot, policy gives the same
    /// verdict and sets the same state whatever the route's state, so a
    /// route it rejects is rejected with every state and the RIB does not
    /// ask again with each of the others. `true`, the default, is always
    /// correct; `false` only saves those questions.
    fn import_reads_rov(&self, _peer: &PeerInfo) -> bool {
        true
    }
}

/// What import policy asks of the validation data itself ([`Policies::import_checks`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checks {
    /// It has paths verified with the ASPA records.
    pub paths: bool,
    /// It asks for the state that the route would have with another origin.
    pub origins: bool,
}

/// What the kernel gets of a route ([`Policies::for_kernel`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForKernel {
    /// The route.
    AsItIs,
    /// Nothing.
    Nothing,
    /// The route, changed.
    With {
        /// The address for what this host sends by it itself, if any.
        source: Option<IpAddr>,
        /// Its metric, if it is not that of all others.
        metric: Option<u32>,
    },
}

/// The validation state of a route as it leaves. RFC 8893 §3: "When applied
/// to egress policy, validation state MUST be determined using the effective
/// origin AS of the route as it will (or would) be announced to the peer.
/// The effective origin AS may differ from that of the route in the RIB due
/// to commonly available knobs, such as removal of private ASes,
/// confederation handling, and other modifications of the origin AS."
#[derive(Clone, Copy)]
pub struct Egress<'a> {
    /// The state the route is used with: the one import policy set, else the
    /// one the lookup gave it.
    pub used: RovState,
    /// The neighbor that the route is from, or what stands for a source of our own
    /// ([`LocalSource`]), and what kind of a neighbor that is.
    pub from: (IpAddr, PeerKind),
    /// Whether it is sent: what an operator is shown is what policy makes of the attributes,
    /// without the next hop that the session gives it.
    pub is_sent: bool,
    /// Whether the next hop of the route is on the one link to the neighbor, who may be told
    /// of it as it is.
    pub on_link: bool,
    /// Of a route of our own that goes to a router: that one.
    pub gateway: Option<IpAddr>,
    /// Whether the neighbor and the one that the route is from are on one link of ours.
    same_link: bool,
    /// The destination.
    prefix: Prefix,
    /// The path the route was received with.
    received: PathRef<'a>,
    /// Our AS, and the one that ends the path of a route of our own on this
    /// session (RFC 7705 §3.3).
    us: (Asn, Asn),
    source: &'a dyn ValidationSource,
}

impl std::fmt::Debug for Egress<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field("used", &self.used)
            .field("prefix", &self.prefix)
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

impl Egress<'_> {
    /// The state of the route if it leaves with `path`, before our own AS is
    /// put in front: the state it is used with, unless its origin is another
    /// than that it came with.
    #[must_use]
    pub fn state(&self, path: PathRef<'_>) -> RovState {
        let origin = RouteOrigin::from_as_path(&path, self.us.1);
        if origin == RouteOrigin::from_as_path(&self.received, self.us.0) {
            self.used
        } else {
            self.source.rov(self.prefix, origin)
        }
    }

    /// The state of a route to `prefix` that `origin` originates.
    #[must_use]
    pub fn origin(&self, prefix: Prefix, origin: RouteOrigin) -> RovState {
        self.source.rov(prefix, origin)
    }

    /// The verdict on `path`, as one that goes in `direction`.
    #[must_use]
    pub fn path(&self, path: PathRef<'_>, direction: PathDirection) -> AspaState {
        self.source.aspa(path, direction)
    }
}

/// The policy that accepts every route unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcceptAll;

impl Policies for AcceptAll {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        Verdict::Accept.into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }

    fn exports_alike(&self, _: &PeerInfo, _: &PeerInfo) -> bool {
        true
    }
}

/// A Loc-RIB change the FIB must follow (RFC 4271 §9.3): another best
/// route, or the same one through another hop (its next hop resolves
/// through another gateway or interface, see [`nexthop`]), or shared among
/// other hops ([`multipath`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FibChange {
    /// The family.
    pub family: AddressFamily,
    /// The destination.
    pub prefix: Prefix,
    /// The hop the route goes through now, or `None` when the destination
    /// is gone.
    pub next_hop: Option<Hops>,
    /// The hop it replaces, as the FIB was last given it, or `None` when
    /// the destination is new.
    pub previous: Option<Hops>,
}

/// What the RIB asks its owner to do after an input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Install, replace or delete a kernel route.
    Fib(FibChange),
    /// Write framed UPDATE messages to a peer, in order.
    Send {
        /// The peer.
        peer: IpAddr,
        /// Framed messages.
        messages: Vec<Vec<u8>>,
    },
    /// Write framed UPDATE messages to several peers, in order with those of
    /// [`Output::Send`] for each. The peers are the same list, and not only equal
    /// ones, as long as they are the same peers.
    SendAll {
        /// The peers.
        peers: Arc<[IpAddr]>,
        /// The one of them that they do not go to.
        but: Option<IpAddr>,
        /// Framed messages.
        messages: Vec<Vec<u8>>,
    },
    /// The IGP in this place among [`Policies::igps`] is to tell others of `prefix` with
    /// this from now on, or no longer.
    Igp {
        /// Its place.
        igp: usize,
        /// The destination.
        prefix: Prefix,
        /// With what.
        told: Option<igp::Told>,
    },
    /// What comes to us with `label` goes to `hop` from now on, with its labels in place of
    /// this one, or nowhere.
    Label {
        /// The label, one of ours ([`Rib::set_labels`]).
        label: bgpfc_wire::vpn::Label,
        /// Where to.
        hop: Option<Hop>,
    },
    /// A route for the table of another RIB, or the end of one there ([`crossing`]).
    Crossed(Box<crossing::Crossed>),
    /// There is no label left to give: routes with next hops that have none do not go to
    /// neighbors that have routes with labels. The caller logs it.
    OutOfLabels,
    /// Routes that no message to the peer has room for, which it is told are gone
    /// (RFC 4271 §9.2); the caller logs it.
    NotSent {
        /// The peer.
        peer: IpAddr,
        /// Which.
        unsent: export::Unsent,
    },
    /// Something could not be encoded for a peer; the caller logs it.
    EncodeFailed {
        /// The peer.
        peer: IpAddr,
        /// Why.
        error: bgpfc_wire::error::EncodeError,
    },
    /// The peer has more routes than a prefix limit that ends the session allows
    /// (RFC 4271 §6.7). The RIB has already dropped every route the peer
    /// sent and forgotten the peer, so nothing it sends from now on is
    /// used; the caller ends the session with a Cease / Maximum Number of
    /// Prefixes Reached carrying the family and the limit (RFC 4486 §4). Or the peer
    /// was about to be sent more than it may be ([`Counted::Sent`]): the RIB goes on
    /// until it is told that the session is down.
    PrefixLimitExceeded {
        /// The peer.
        peer: IpAddr,
        /// The limit, with the family as the peer knows it.
        limit: PrefixLimit,
    },
    /// The routes of a session reached one of its prefix limits, or the
    /// warning level of one, and the session goes on. The caller logs it.
    PrefixLimit(LimitReport),
    /// Routes treated as withdrawn: their Tunnel Encapsulation attribute is
    /// malformed (RFC 9012 §13), or they are SR Policies without what one needs
    /// (RFC 9830 §4.2.1).
    BadTunnels {
        /// The peer that sent them.
        peer: IpAddr,
        /// Their family.
        family: AddressFamily,
        /// How many there are.
        routes: usize,
    },
    /// Routes ignored because their next hop is semantically incorrect
    /// (RFC 4271 §6.3): our own address on the session, or a link-local one of a neighbor
    /// that is on no link of ours. The caller logs them; no NOTIFICATION is sent and the session stays up.
    InvalidNextHop {
        /// The peer that sent them.
        peer: IpAddr,
        /// Their family.
        family: AddressFamily,
        /// The next hop they came with.
        next_hop: NextHop,
        /// The routes.
        prefixes: Vec<Prefix>,
    },
    /// The first route of a session that is held because its next hop is
    /// neither the neighbor nor on a network of ours ([`Held::OffLink`]):
    /// "the error SHOULD be logged" (RFC 4271 §6.3), which the caller does.
    /// The others are counted ([`InputCounters::off_link`]).
    OffLinkNextHop {
        /// The neighbor.
        peer: IpAddr,
        /// The family of the route.
        family: AddressFamily,
        /// The route.
        prefix: Prefix,
        /// Its next hop.
        next_hop: IpAddr,
    },
    /// A route of our own is RPKI Invalid: announced all the same, and
    /// dropped by whoever validates. The caller logs it.
    OwnRouteInvalid {
        /// Where it comes from.
        source: LocalSource,
        /// The route.
        prefix: Prefix,
    },
    /// Routes ignored because they are route leaks by RFC 9234 §5: they
    /// came with the Only to Customer attribute from a customer or an
    /// RS-Client, or from a peer with another AS in it. Such a route "MUST
    /// be considered ineligible", so it is not kept and one the peer sent
    /// before for the prefix is withdrawn. The caller logs it; no
    /// NOTIFICATION is sent and the session stays up.
    RouteLeak {
        /// The peer that sent them.
        peer: IpAddr,
        /// Their family.
        family: AddressFamily,
        /// The AS in the attribute.
        otc: Asn,
        /// How many routes of the UPDATE were leaks.
        routes: usize,
        /// The first of them.
        first: Prefix,
    },
    /// Routes ignored because their prefixes are no networks of hosts
    /// ([`Prefix::is_bogus`]). RFC 4271 §6.3: "an error SHOULD be logged locally, and the
    /// prefix SHOULD be ignored". The caller logs them; the session stays up.
    BogusPrefixes {
        /// The peer that sent them.
        peer: IpAddr,
        /// Their family.
        family: AddressFamily,
        /// How many there were in a part of an UPDATE.
        routes: usize,
        /// The first of them.
        first: Prefix,
    },
    /// Routes in the Adj-RIBs-In changed RFC 6811 validation state with
    /// the validation source (see [`Rib::validation_changed`]): one report
    /// per change of the source, counted, with the routes that moved among
    /// valid, invalid and not-found listed up to a bound, however many
    /// routes it moved. The caller logs it. The state a route gets on
    /// arrival is its first, not a change, and is not reported.
    Revalidated(Revalidation),
    /// The operator's enforcement mode changed (see
    /// [`Rib::set_enforcement`]), and every route was judged again under
    /// it: one report, counted, followed by the FIB changes and UPDATEs
    /// that follow. The caller logs it.
    Enforcement(Rejudged),
    /// The operator's startup setting changed (see [`Rib::set_startup`]),
    /// and every route used with state `disabled` was judged again under
    /// it: one report, counted, followed by the FIB changes and UPDATEs
    /// that follow. The caller logs it.
    Startup(StartupChange),
    /// The operator's ASPA mode changed (see [`Rib::set_aspa`]), and the
    /// path of every route was verified again under it: one report,
    /// counted, followed by the FIB changes and UPDATEs that follow. The
    /// caller logs it.
    Aspa(AspaRejudged),
    /// The routes of peers whose import policy changed were put through
    /// it again, from the Adj-RIBs-In (see [`Rib::reimport`]): one report,
    /// counted, followed by the FIB changes and UPDATEs that follow, then
    /// an [`Output::RequestRoutes`] for each peer it names to ask. The
    /// caller logs it.
    Reimported(Reimport),
    /// Ask `peer` for its routes of `families` again with ROUTE-REFRESH
    /// (RFC 2918 §4): import policy dropped some of them earlier, which
    /// the Adj-RIB-In does not keep, and the policy now in use may take
    /// them. The peer advertised the capability and these families.
    RequestRoutes {
        /// The peer.
        peer: IpAddr,
        /// The families, in the order the policy first dropped a route of
        /// each.
        families: Vec<AddressFamily>,
    },
    /// A change of the kernel's routing table changed what next hops
    /// resolve to (see [`Rib::kernel`]): one report, counted, with each
    /// next hop it moved, followed by the FIB changes and UPDATEs that
    /// follow. The caller logs it.
    NextHops(NextHopsChanged),
    /// Stale routes of a peer were removed (RFC 4724 §4.2): the caller
    /// logs it. The FIB and the other peers have been told through the
    /// outputs that came with it.
    StaleRemoved {
        /// The peer.
        peer: IpAddr,
        /// The family, or `None` for all the peer had.
        family: Option<AddressFamily>,
        /// How many routes.
        routes: usize,
        /// Why.
        why: StaleEnd,
    },
    /// The Restart Time of a peer whose session is down is over, and its
    /// routes of the family are kept beyond it (RFC 9494 §4.2): the caller
    /// logs it.
    LongLived {
        /// The peer.
        peer: IpAddr,
        /// The family.
        family: AddressFamily,
        /// How many routes.
        routes: usize,
        /// How long they may stay.
        time: Duration,
    },
    /// A message of a route refresh from the peer was ignored (RFC 7313
    /// §4): the caller logs it, as the RFC asks.
    RefreshIgnored {
        /// The peer.
        peer: IpAddr,
        /// The family.
        family: AddressFamily,
        /// Why.
        why: RefreshIgnored,
    },
    /// Route selection for `family` is no longer deferred (RFC 4724
    /// §4.1): the Loc-RIB is complete for it. The RIB has kept the FIB
    /// and the peers out of it until now; the caller brings the FIB in
    /// line with [`Rib::fib_routes_of`] (the routes it holds that the
    /// Loc-RIB does not go), and the peers are sent their tables after it.
    SelectionDone {
        /// The family.
        family: AddressFamily,
    },
}

impl Output {
    /// The UPDATE messages this has for peers, and who they are for.
    #[must_use]
    pub fn updates(&self) -> Option<(Vec<IpAddr>, &[Vec<u8>])> {
        match self {
            Output::Send { peer, messages } => Some((vec![*peer], messages)),
            Output::SendAll {
                peers,
                but,
                messages,
            } => {
                let peers = peers.iter().filter(|p| Some(**p) != *but);
                Some((peers.copied().collect(), messages))
            }
            _ => None,
        }
    }
}

/// Where the RIB puts what an input produces, in order. A `Vec` collects
/// it; the daemon hands each output on as it comes, so that a peer with a
/// full table going down does not first build a list of a million FIB
/// changes.
pub trait Sink {
    /// Take the next output.
    fn put(&mut self, output: Output);

    /// The peers that so much waits for by now that they are to be sent the latest of each
    /// route alone, once they have read it ([`Rib::catch_up`]). Asked after each UPDATE put.
    fn behind(&mut self) -> Vec<IpAddr> {
        Vec::new()
    }
}

impl Sink for Vec<Output> {
    fn put(&mut self, output: Output) {
        self.push(output);
    }
}

/// A route the RIB holds: the peer it came from, its attributes as import
/// policy gave them, and its validation verdicts.
#[derive(Clone, Copy, Debug)]
pub struct RouteRef<'a> {
    /// The peer it came from.
    pub peer: IpAddr,
    /// Its attributes.
    pub attrs: &'a Arc<AttrSet>,
    /// Its attributes as its peer sent them ([`Received::get`]).
    pub received: Received<'a>,
    /// Its RFC 6811 §2 validation state: what the lookup gave it.
    pub rov: RovState,
    /// The validation state import policy set, if it set one (RFC 6811
    /// §3), which the route is used with in place of `rov`.
    pub rov_set: Option<RovState>,
    /// Its ASPA verdict; `disabled` where none was made: with ASPA off, or
    /// from a peer the operator gave no BGP Role.
    pub aspa: AspaState,
    /// Why the Adj-RIB-In holds it while it is no candidate, if it is not
    /// one: for its validation state, or for its next hop.
    pub held: Option<Held>,
    /// The Path Identifier its peer sent it with (RFC 7911 §3): `Some` for
    /// a route of a family the peer sends with them, zero included.
    pub path_id: Option<PathId>,
    /// The session it came over ended and it is kept until its peer sends
    /// it again (RFC 4724 §4.2).
    pub stale: bool,
    /// It shares the traffic with the best route, or is the best and
    /// shares it with others ([`multipath`]).
    pub shared: bool,
}

/// The attributes of a route as its peer sent them.
#[derive(Clone, Copy)]
pub struct Received<'a>(&'a AttrPool, &'a Packed);

impl Received<'_> {
    /// They themselves, made anew where import policy changed some.
    #[must_use]
    pub fn get(&self) -> Arc<AttrSet> {
        self.0.received(self.1)
    }
}

/// The attributes that several routes came with, each once for those that are packed
/// alike.
#[derive(Default)]
pub struct ReceivedSets(HashMap<usize, Arc<AttrSet>>);

impl ReceivedSets {
    /// [`Received::get`], the same for a route like one before.
    ///
    /// Time: O(1), and for the first O(a), a the size of the attributes.
    pub fn get(&mut self, received: Received<'_>) -> Arc<AttrSet> {
        let set = self.0.entry(received.1.at());
        Arc::clone(set.or_insert_with(|| received.get()))
    }
}

impl std::fmt::Debug for Received<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.get().fmt(f)
    }
}

impl RouteRef<'_> {
    /// The validation state the route is used with: the one import policy
    /// set, else the one the lookup gave it. Export policy sees this one.
    #[must_use]
    pub fn effective_rov(&self) -> RovState {
        self.rov_set.unwrap_or(self.rov)
    }
}

struct PeerState {
    info: PeerInfo,
    /// The tables it is being sent, one after the other.
    walks: Vec<Walk>,
    /// What it wants of the families that it may send filters for.
    wanted: FamilyMap<orf::Wanted>,
    /// Which VPNs it has, if it says so (RFC 4684).
    members: Option<Box<members::Members>>,
    /// What its routes did, with route flap damping.
    damper: Option<Box<damping::Damper>>,
    /// What Phase 2 compares about the peer, for every route it sent.
    neighbor: Neighbor,
    /// Families disabled after an incorrect multiprotocol attribute
    /// (RFC 4760 §7); no more routes are accepted for them this session.
    disabled: Vec<AddressFamily>,
    /// Routes in the Adj-RIB-Out per family. The Adj-RIB-Out itself is
    /// not stored (RFC 4271 §3.2 asks for the information, not a table):
    /// what the peer was last told about a destination is what export
    /// makes of its best route, since every change of that best route is
    /// sent as it happens, a policy change is compared under both
    /// policies ([`Rib::set_policies`]), and pacing keeps what the peer
    /// has for the destinations it holds back ([`pacing`]). A copy per
    /// peer would cost tens of megabytes for each full table sent.
    advertised: FamilyMap<usize>,
    /// Routes of each family in the Adj-RIB-In: what
    /// [`PeerStats::received`] reports and the RFC 4271 §6.7 limit counts.
    adj_in_count: FamilyMap<usize>,
    /// Where they are, while they are few.
    few: Option<few::Few>,
    /// How many of those are held and no candidate ([`Held`]): what
    /// [`PeerStats::held`] reports. Kept as routes come, go and change
    /// places, so that the control plane never walks the table for it.
    adj_in_held: FamilyMap<usize>,
    /// How many of those are held for what import policy says of them, kept likewise.
    adj_in_refused: FamilyMap<usize>,
    /// How many of them are stale ones ([`Rib::stale_routes`]), kept likewise.
    adj_in_stale: FamilyMap<usize>,
    /// How many of them are the best of their destination, kept likewise.
    chosen: FamilyMap<usize>,
    /// The RFC 4271 §9.2.1.1 pacing state per family.
    pacing: FamilyMap<Pacing>,
    /// While the peer is behind with reading what it was sent, so that pacing holds back every
    /// route for it: what of that is next as it catches up.
    behind: Option<Vec<(AddressFamily, Prefix)>>,
    /// Families in which import policy dropped a route this session (see
    /// `judge`): the Adj-RIB-In lacks it, and only the peer can send it
    /// again (RFC 2918). [`Rib::reimport`] asks for a family and forgets
    /// it; a route the policy then drops again notes it again.
    filtered: Vec<AddressFamily>,
    /// What the peer has been sent of each prefix, for the families it is
    /// sent several paths of (RFC 7911 §5); empty for any other.
    sent: FamilyMap<Sent>,
    /// For a client of a route server, what it has where that is not the best
    /// route.
    instead: FamilyMap<route_server::Instead>,
    /// The session is going down: its routes are being removed, and it is
    /// sent nothing more. Stays set for a session that is down while its
    /// routes are kept as stale (RFC 4724 §4.2).
    leaving: bool,
    /// The routes of the peer kept as stale, and the timers that end it
    /// (RFC 4724 §4.2); `None` for a peer none of whose routes are.
    stale: Option<restart::Stale>,
    /// The route refreshes the peer has begun and not ended: the routes of
    /// those families it has not sent again are stale (RFC 7313 §4). Empty
    /// for a session without Enhanced Route Refresh.
    refreshing: Vec<refresh::Refreshing>,
    /// How many the peer has begun of late.
    begun: Vec<refresh::Begun>,
    /// For a peer that advertised Graceful Restart on a session with
    /// Enhanced Route Refresh: the families whose End-of-RIB has not come,
    /// for which a `BoRR` is ignored (RFC 7313 §4). Empty otherwise.
    awaiting_end_of_rib: Vec<AddressFamily>,
    /// What became of the session's UPDATEs.
    input: InputCounters,
    /// How the session stands with its prefix limits.
    limits: Limits,
}

impl PeerState {
    /// The destinations that are no IP prefixes of which something is remembered
    /// for the peer, though there may be no route to them any more: what it has
    /// yet to be told, or how its own routes flapped.
    fn minded(&self) -> impl Iterator<Item = Prefix> {
        let held = self.pacing.iter().flat_map(|(_, x)| x.all_held());
        let sent = self.sent.iter().flat_map(|(_, s)| s.iter());
        let instead = self.instead.iter().flat_map(|(_, i)| i.iter());
        let rejected = self.limits.rejected.iter().flat_map(|(_, r)| r);
        (held.map(|(p, _)| p))
            .chain(sent.map(|(p, _)| p))
            .chain(instead.map(|(p, _)| p))
            .chain(rejected.map(|(p, _)| *p))
            .chain(self.damper.iter().flat_map(|d| d.minded()))
            .filter(Prefix::is_object)
    }

    /// Routes of `family` in the Adj-RIB-In.
    fn received(&self, family: AddressFamily) -> usize {
        self.adj_in_count.get(family).copied().unwrap_or(0)
    }

    /// [`received`](Self::received) with the routes added minus those
    /// removed by an UPDATE being applied, `delta`, not yet counted.
    fn received_with(&self, family: AddressFamily, delta: &FamilyMap<isize>) -> usize {
        self.received(family)
            .saturating_add_signed(delta.get(family).copied().unwrap_or(0))
    }

    /// Whether the peer has sent more routes than `all`, a limit on
    /// [`Counted::Received`], allows, `route` having come and been `kept` or not; `rejected`
    /// are those that were not.
    ///
    /// Time: O(1).
    fn is_past_received(
        &self,
        all: PrefixLimit,
        rejected: &mut HashSet<(Prefix, u32)>,
        counts: &Counts,
        route: (Prefix, u32),
        kept: bool,
    ) -> bool {
        if kept {
            rejected.remove(&route);
        } else {
            rejected.insert(route);
        }
        let others = self.limits.shared.as_ref().map_or(0, |s| s.others(&all));
        let count = self.received_with(all.family, &counts.all);
        others + count + rejected.len() > all.max as usize
    }

    /// Whether routes of `family` from the peer are ignored.
    ///
    /// RFC 4760 §8 needs both sides to advertise a family only for a
    /// bi-directional exchange: our capability is what lets the peer
    /// send routes of one (RFC 5492 §3), so those of every family we
    /// advertised are taken, negotiated or not. Routes of a family we
    /// did not advertise are ignored, as are those of a family disabled
    /// by RFC 4760 §7.
    fn ignores(&self, family: AddressFamily) -> bool {
        self.disabled.contains(&family) || !self.info.receives(family)
    }

    /// How many routes `limit` counts now.
    fn counted(&self, limit: &PrefixLimit) -> usize {
        self.counted_with(limit, &Counts::default())
    }

    /// [`counted`](Self::counted) with the changes of an UPDATE being applied, not yet counted;
    /// without those that it had policy reject for [`Counted::Received`], and for those sent.
    ///
    /// Time: O(1).
    fn counted_with(&self, limit: &PrefixLimit, delta: &Counts) -> usize {
        let others = self.limits.shared.as_ref().map_or(0, |s| s.others(limit));
        others + self.counted_here(limit, delta)
    }

    /// The same without those of other parts of the table.
    fn counted_here(&self, limit: &PrefixLimit, delta: &Counts) -> usize {
        match limit.counted {
            Counted::Kept => self.received_with(limit.family, &delta.all),
            Counted::Accepted => {
                let kept = self.received_with(limit.family, &delta.all);
                // They are there to be looked at.
                if self.info.options.rejected == Rejected::Dropped {
                    return kept;
                }
                let refused = self.adj_in_refused.get(limit.family).copied().unwrap_or(0);
                let more = delta.refused.get(limit.family).copied().unwrap_or(0);
                kept.saturating_sub(refused.saturating_add_signed(more))
            }
            Counted::Received => {
                let rejected = self.limits.rejected.get(limit.family);
                self.received(limit.family) + rejected.map_or(0, HashSet::len)
            }
            Counted::Sent => self.limits.sent(&self.info, limit.family).unwrap_or(0),
        }
    }

    /// Routes of `family` held in the Adj-RIB-In and no candidates.
    fn held(&self, family: AddressFamily) -> usize {
        self.adj_in_held.get(family).copied().unwrap_or(0)
    }
}

/// A route that may go to a peer ([`Rib::offered_after`]).
#[derive(Debug)]
pub struct Offered<'a> {
    /// The destination.
    pub prefix: Prefix,
    /// Its best route.
    pub route: RouteRef<'a>,
    /// The validation state it leaves with.
    pub leaves: RovState,
    /// What export policy makes of its attributes; `None` if it rejects the route.
    pub accepted: Option<Arc<AttrSet>>,
}

/// The routes of a family ([`Rib::totals`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// Those that take part in route selection.
    pub candidates: usize,
    /// Those that are held.
    pub held: usize,
    /// The chosen ones, one for each destination that has any.
    pub chosen: usize,
}

/// Counters about one peer, for the control plane.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// Routes accepted from the peer, per family it may send, with those
    /// held for their validation state or an unresolvable next hop
    /// ([`Held`]), which the Adj-RIB-In holds too (RFC 6811 §2, RFC 4271
    /// §9.1.2): what the RFC 4271 §6.7 limit counts.
    pub received: Vec<(AddressFamily, usize)>,
    /// How many of `received` are held and no candidate ([`Held`]), in
    /// the same families and order.
    pub held: Vec<(AddressFamily, usize)>,
    /// How many of `received` are the best of their destination, likewise.
    pub chosen: Vec<(AddressFamily, usize)>,
    /// Routes advertised to the peer, per negotiated family.
    pub advertised: Vec<(AddressFamily, usize)>,
    /// The entries of the peer's filters, for each family that it may send some
    /// for (RFC 5291).
    pub filters: Vec<(AddressFamily, usize)>,
    /// What became of its UPDATEs.
    pub input: InputCounters,
    /// The prefix limits the session is over, or was until lately.
    pub over: Vec<(AddressFamily, Counted)>,
}

/// What became of the UPDATEs of one session, as RFC 7854 §4.8 counts it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputCounters {
    /// Routes announced.
    pub announced: u64,
    /// Routes withdrawn, whether there were any or not.
    pub withdrawn: u64,
    /// Those that there were not.
    pub withdrawn_in_vain: u64,
    /// Those announced that are kept from the Adj-RIB-In whatever policy says, such as
    /// looped ones.
    pub refused: u64,
    /// Routes import policy rejected.
    pub rejected: u64,
    /// Announcements of a route the RIB had, with nothing changed.
    pub duplicate_announcements: u64,
    /// Sets of routes with our `CLUSTER_ID` in their `CLUSTER_LIST` (RFC
    /// 4456 §8).
    pub cluster_loops: u64,
    /// Sets of routes with our AS in their `AS_PATH` (RFC 4271 §9.1.2).
    pub as_loops: u64,
    /// Sets of routes with our BGP Identifier as `ORIGINATOR_ID` (RFC 4456
    /// §8).
    pub originator_loops: u64,
    /// Announcements of a route with a next hop that is not on a network of
    /// ours, from a neighbor that is ([`Held::OffLink`]).
    pub off_link: u64,
}

impl InputCounters {
    /// Add `more` to them.
    fn add(&mut self, more: &InputCounters) {
        self.announced += more.announced;
        self.withdrawn += more.withdrawn;
        self.withdrawn_in_vain += more.withdrawn_in_vain;
        self.refused += more.refused;
        self.rejected += more.rejected;
        self.duplicate_announcements += more.duplicate_announcements;
        self.cluster_loops += more.cluster_loops;
        self.as_loops += more.as_loops;
        self.originator_loops += more.originator_loops;
        self.off_link += more.off_link;
    }
}

/// A wake-up for destinations of one peer (RFC 4271 §9.2.1.1): held
/// advertisements may go out. Which, its [`Pacing`] has a list of ([`Pacing::due`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Deadline {
    at: Tick,
    peer: PeerId,
    family: AddressFamily,
}

/// All RIB state.
pub struct Rib {
    /// Which part of a table over several RIBs it is.
    shard: Shard,
    /// The routes of our own.
    locals: Locals,
    /// The peers whose filters are waited for.
    awaited: Vec<orf::Awaited>,
    /// The aggregates among them.
    aggregates: Aggregates,
    /// Adj-RIBs-In and Loc-RIB together: every route per destination,
    /// the best first.
    tables: FamilyMap<Table>,
    /// Everything else. Kept apart from the tables so that a table can be
    /// walked while Phase 3 updates the peers' Adj-RIBs-Out.
    s: Sessions,
    /// Buffers each UPDATE reuses.
    /// Handed from one input to the next as it is, not copied: it is some size. `None` while
    /// one has it.
    scratch: Option<Box<Scratch>>,
    /// Routes that are being imported again after a change of policy.
    again: Option<reimport::Again>,
    /// Routes that are being validated again, after a change that may concern them all.
    restating: Option<validation::Restating>,
    /// What the parts of the table share while they do.
    judged: Option<Arc<Common>>,
}

struct Sessions {
    /// While it is kept when each route last changed, what that is counted from.
    times: Option<Instant>,
    cx: Context,
    /// Peers that are up, by slot; `None` is a free slot.
    peers: Vec<Option<PeerState>>,
    /// The slot of each peer that is up.
    by_addr: HashMap<IpAddr, PeerId>,
    /// How many peers that are up are sent several paths of some family
    /// (RFC 7911 §5), so that a change to a destination looks for them
    /// only if there are any.
    path_senders: usize,
    /// The routes behind the best ones.
    backups: backup::Backups,
    /// How many destinations a peer is sent at once ([`Rib::set_page`]).
    page: usize,
    /// How many routes to a destination the FIB gets.
    multipath: Multipath,
    /// The hops of each destination the FIB was given several for.
    several: PrefixMap<Hops>,
    /// A route has come with several hops of its own ([`Extra::hops`]).
    hops_given: bool,
    /// What the IGPs tell others of.
    telling: igp::Telling,
    /// What goes to the tables of other RIBs.
    crossings: crossing::Crossings,
    /// Pending wake-ups, earliest first, one for each second in which a
    /// `Pacing` has destinations to wake. It has the list of them, which goes
    /// with it when the peer does, and so do these entries.
    deadlines: BinaryHeap<Reverse<Deadline>>,
    /// Whether the routes of any peer are damped: without one no input asks each of them.
    damps: bool,
    /// Pending sweeps of a peer's pacing for a family, earliest first,
    /// one live entry each likewise.
    sweeps: BinaryHeap<Reverse<(Tick, PeerId, AddressFamily)>>,
    /// Wake-ups for Graceful Restart (RFC 4724 §4): the time a session has
    /// to come back in, the time stale routes are kept, and the time route
    /// selection is deferred, earliest first. An entry that no longer
    /// matches what it wakes is ignored when due, as with `deadlines`.
    restart_timers: BinaryHeap<Reverse<restart::Timer>>,
    /// The families whose route selection is deferred while we are
    /// restarting (RFC 4724 §4.1), and for what.
    deferral: FamilyMap<restart::Waiting>,
    /// Pacing time, counted from the first instant the RIB was given.
    clock: Option<Clock>,
    /// The time of the input being handled ([`Sessions::tick`]).
    at: Now,
    /// RFC 4271 §10 jitter for the pacing intervals.
    jitter: Jitter,
    /// The next hops the routes use, what they resolve to, and the
    /// destinations of each (RFC 4271 §9.1.2).
    nexthops: NextHops,
    sids: sids::Sids,
    /// Whether routes to IP prefixes go over `SRv6`.
    services: Option<services::Services>,
    /// The destinations another route was chosen for, while someone wants
    /// to know ([`Rib::watch`]).
    chosen: Option<Vec<(AddressFamily, Prefix)>>,
    /// Peers and families that have room again under the limit on what the
    /// peer is sent, to be sent whole ([`Rib::send_held_back`]).
    room: Vec<(PeerId, AddressFamily)>,
    /// Which routes aggregation keeps from whom.
    summaries: Arc<Summaries>,
    /// The best routes that changed within aggregates since
    /// [`Rib::aggregate`] last looked.
    moved: Vec<Moved>,
    /// The validation source before the change being applied: what the peers
    /// have was exported by it.
    validated_by: Option<Arc<dyn ValidationSource>>,
    /// The peers that are told the same ([`Sessions::groups`]), if nothing that
    /// decides on it has changed since they were last asked for.
    groups: Option<Arc<groups::Groups>>,
}

/// What import and export apply to a route.
struct Context {
    /// The AS we are in, and the one the outside knows.
    us: Ases,
    /// Our BGP Identifier, which an `ORIGINATOR_ID` may name (RFC 4456
    /// §8).
    router_id: Option<RouterId>,
    policies: Arc<Local>,
    /// The destinations that are no IP prefixes.
    names: Names,
    /// What is to be known of the flow specifications among them.
    flows: Flows,
    /// Where validation states come from (issue #56): [`NullSource`],
    /// every route `Disabled`, until [`Rib::validation_changed`] says
    /// otherwise.
    validation: Arc<dyn ValidationSource>,
    /// Whether there are routes with states of the source before, which are still to be validated
    /// again ([`validation::Restating`]).
    has_old_states: bool,
    /// What acts on the verdicts.
    acting: Acting,
}

/// What a route's validation verdicts do to its use beyond policy.
#[derive(Clone, Copy)]
struct Acting {
    /// What the validation state and the ASPA verdict do:
    /// [`Enforcement::Off`] and [`AspaMode::Off`] until
    /// [`Rib::set_enforcement`] and [`Rib::set_aspa`] say otherwise.
    ranking: Ranking,
    /// What a route not validated yet does: [`Startup::Accept`] until
    /// [`Rib::set_startup`] says otherwise.
    startup: Startup,
}

impl Acting {
    /// Why a route used with validation state `rov` and the ASPA verdict
    /// `aspa` is no candidate, if it is not.
    fn holds(self, rov: RovState, aspa: AspaState) -> Option<Held> {
        if !self.startup.admits(rov) {
            Some(Held::Startup)
        } else if !self.ranking.enforcement.admits(rov) {
            Some(Held::Enforcement)
        } else if !self.ranking.aspa.admits(aspa) {
            Some(Held::Aspa)
        } else {
            None
        }
    }
}

/// The ASPA verdict of `source` for a route `from` sent with `path`, under
/// `mode`: `disabled` with ASPA off, and where no BGP Role says which way
/// the path must run (draft-ietf-sidrops-aspa-verification-29 §5.4: the
/// procedures are chosen by "the relationship" with the neighbor), as from
/// an internal peer.
fn verdict_on_path(
    source: &dyn ValidationSource,
    mode: AspaMode,
    from: &PeerInfo,
    attrs: &AttrSet,
) -> AspaState {
    from_neighbor(verdict_on_hops(source, mode, from, attrs), from, attrs)
}

/// [`verdict_on_path`] but for whether the path starts with the AS of `from`.
fn verdict_on_hops(
    source: &dyn ValidationSource,
    mode: AspaMode,
    from: &PeerInfo,
    attrs: &AttrSet,
) -> AspaState {
    // §5: for routes to IPv4 and IPv6 prefixes.
    let verifies = mode.verifies()
        && !matches!(
            attrs.marks().forward,
            Forward::Nowhere | Forward::Loose | Forward::Overlay
        );
    match from.role.and_then(PathDirection::for_local_role) {
        Some(direction) if verifies => source.aspa(attrs.as_path(), direction),
        _ => AspaState::Disabled,
    }
}

/// `verdict`, that on the hops of a path, for one that `from` sent: Invalid where the path does
/// not start with its AS, which is accepted without `enforce-first-as`.
///
/// draft-ietf-sidrops-aspa-verification-29 §5.5, §5.6: "If the receiving AS is not an
/// RS-client and the most recently added AS in the `AS_PATH` does not match the neighbor AS,
/// then the procedure halts with the outcome "Invalid"."
fn from_neighbor(verdict: AspaState, from: &PeerInfo, attrs: &AttrSet) -> AspaState {
    let its_own = from.role == Some(Role::RouteServerClient)
        || attrs.as_path().first_asn() == Some(from.remote_as);
    if its_own || verdict == AspaState::Disabled {
        verdict
    } else {
        AspaState::Invalid
    }
}

/// A destination whose best route went from one to the other when a peer
/// went, which the FIB has been told and the other peers have not.
type Untold = (AddressFamily, Prefix, Option<Route>, Option<Route>);

/// What is on its way while the routes of a peer go.
#[derive(Default)]
struct Leaving {
    untold: Vec<Untold>,
    /// Some destination is left without its second or its third best route in place.
    lacks_order: bool,
    /// How many are told in `batches`.
    unsent: usize,
    batches: Batches,
}

/// How many of them are kept: few enough that their attributes are still at hand.
const UNTOLD: usize = 1 << 8;

/// After how many of them the peers are sent what there is for them: the more there
/// are, the more routes share an UPDATE, and the longer the peers wait for the first.
const UNSENT: usize = 1 << 17;

/// UPDATEs being built during one input, per peer and family.
#[derive(Default)]
struct Batches {
    own: Vec<(PeerId, AddressFamily, Batch)>,
    /// What there is for each peer that something was asked or built for, by its number.
    peers: Vec<ForPeer>,
    /// For those of `groups` that are told together.
    shared: Vec<groups::Shared>,
    groups: Arc<groups::Groups>,
    /// What export policy made for each of them last.
    made: Vec<LastMade>,
}

/// What export policy made last of a route from before the input, and of one of now.
type LastMade = [Option<MadeFor>; 2];

#[derive(Default)]
struct ForPeer {
    /// Where its batches are in [`Batches::own`]: one for each family of the input.
    places: Vec<(AddressFamily, usize)>,
    made: LastMade,
}

/// What was done to a route that policy leaves as it is, where the next hop stays: for the
/// next with the same attributes. Policy counts from 0.
const THIRD_PARTY: usize = usize::MAX;

/// `verdict` on `best` with whom its neighbor is told to send the packets to, if that is another
/// than the session would say by itself ([`third_party`]). `last` becomes [`THIRD_PARTY`] where
/// that is all that is done to the route.
///
/// Time: O(1), and O(a) if there is another, a the size of the attributes.
fn with_next_hop(
    about: (AddressFamily, Source, bool),
    best: &Route,
    verdict: Verdict,
    (egress, to): (&Egress<'_>, &PeerInfo),
    last: &mut Option<usize>,
) -> (Verdict, Option<(NextHop, Forward)>) {
    let changed = match &verdict {
        Verdict::Reject => return (verdict, None),
        Verdict::Modified(a) => Some(&**a),
        Verdict::Accept => None,
    };
    let told = third_party::told(about, best, changed, egress, to);
    if told.is_none() || changed.is_some() {
        return (verdict, told);
    }
    *last = Some(THIRD_PARTY);
    (Verdict::Modified(best.attrs.unpack().into()), told)
}

/// What export policy made of the attributes of a route, for the next one with the same
/// ([`Policies::export_next`]).
struct MadeFor {
    family: AddressFamily,
    from: PeerId,
    of: Arc<AttrSet>,
    /// What it did, by its own number.
    did: usize,
    /// What came of it: interned, unless it is what was sent before the input, which is
    /// only compared with.
    attrs: Arc<AttrSet>,
}

impl MadeFor {
    fn exported(&self, past: bool) -> Exported {
        let attrs = Arc::clone(&self.attrs);
        if past {
            Exported::Changed(attrs)
        } else {
            Exported::Own(attrs)
        }
    }
}

impl Batches {
    fn for_peer(&mut self, peer: PeerId) -> &mut ForPeer {
        let i = peer.index();
        if self.peers.len() <= i {
            self.peers.resize_with(i + 1, ForPeer::default);
        }
        &mut self.peers[i]
    }

    /// Time: O(f), f the families of the input.
    fn get(&mut self, peer: PeerId, family: AddressFamily) -> &mut Batch {
        let next = self.own.len();
        let places = &mut self.for_peer(peer).places;
        let i = if let Some((_, i)) = places.iter().find(|(f, _)| *f == family) {
            *i
        } else {
            places.push((family, next));
            self.own.push((peer, family, Batch::default()));
            next
        };
        &mut self.own[i].2
    }

    /// Forget all that policy made, and where the batches were; the sets that this held.
    ///
    /// Time: O(p), p the peers something was built for.
    fn forget(&mut self) -> impl Iterator<Item = Arc<AttrSet>> + '_ {
        let made = (self.peers.drain(..).map(|p| p.made)).chain(self.made.drain(..));
        made.flatten().flatten().flat_map(|m| [m.attrs, m.of])
    }
}

/// A destination an input changed: its best route before the first
/// change and after the last. Phase 3 runs when they differ.
struct Dirty {
    family: AddressFamily,
    prefix: Prefix,
    old: Option<Route>,
    new: Option<Route>,
    /// A later entry for a destination listed earlier, merged into it.
    merged: bool,
}

/// Buffers an UPDATE reuses, so that one costs no allocation of its own.
#[derive(Default)]
struct Scratch {
    dirty: Vec<Dirty>,
    /// What became of the routes of the peer whose UPDATE it is, if they are
    /// damped ([`Damping`]).
    flaps: Vec<((AddressFamily, Prefix, u32), damping::Event)>,
    /// Whether they are.
    damps: bool,
    /// How many of `dirty` the UPDATE's withdrawals made; the rest come
    /// from its announcements.
    withdrawn: usize,
    /// Indices of the entries the withdrawals made, sorted by destination.
    order: Vec<u32>,
    /// Attribute sets of the routes removed or replaced, released from
    /// the interner once nothing else of the UPDATE holds them.
    released: Vec<Arc<AttrSet>>,
    /// What import policy made of the attributes of the UPDATE last.
    made: LastByImport,
    /// What the input comes to for the counts of the peer it is of.
    counts: Counts,
    /// Families in which import policy dropped a route of the UPDATE,
    /// for the peer's [`PeerState::filtered`].
    filtered: Vec<AddressFamily>,
    /// The limits that a route was past, and was not kept for.
    discarded: Vec<PrefixLimit>,
    /// The parts of the UPDATE ignored for their next hop (RFC 4271
    /// §6.3) or as route leaks (RFC 9234 §5), and the prefixes ignored, reported before what the
    /// UPDATE changed.
    ignored: Vec<Output>,
    batches: Batches,
    /// The routes that look different after import policy, while someone
    /// wants to know ([`Rib::watch`]). Outlives the input.
    touched: Option<Vec<monitor::Touched>>,
    /// The same, while the times of changes are kept ([`Rib::set_times`]).
    timed: Option<Vec<times::Changed>>,
    /// Some destination is left without its second or its third best route in place.
    lacks_order: bool,
    /// What becomes of the UPDATE.
    input: InputCounters,
    /// The first route of the input held as [`Held::OffLink`].
    off_link: Option<(AddressFamily, Prefix, IpAddr)>,
}

/// What policy made of the attributes of a route, for the next one with the same
/// ([`Policies::import_next`]).
#[derive(Debug)]
struct Made {
    /// The peer the routes are from.
    peer: IpAddr,
    family: AddressFamily,
    of: Arc<AttrSet>,
    /// What it did, by its own number.
    did: usize,
    /// What came of it, interned.
    attrs: Arc<AttrSet>,
}

/// The last thing that import policy made: of the neighbor whose UPDATE it is, or of each of
/// some neighbors while the routes of all are judged again, destination by destination.
#[derive(Debug, Default)]
struct LastByImport {
    one: Option<Made>,
    each: Vec<Option<Made>>,
}

impl LastByImport {
    /// Routes of several neighbors come.
    fn expect_all(&mut self) {
        self.each.resize_with(64, || None);
    }

    /// Of the neighbor `addr`, or of another with the same place.
    ///
    /// Time: O(1).
    fn of(&mut self, addr: IpAddr) -> &mut Option<Made> {
        if self.each.is_empty() {
            return &mut self.one;
        }
        let last = match addr {
            IpAddr::V4(a) => a.octets()[3],
            IpAddr::V6(a) => a.octets()[15],
        };
        &mut self.each[usize::from(last % 64)]
    }

    /// The sets that it holds, which it forgets.
    fn take(&mut self) -> impl Iterator<Item = Arc<AttrSet>> + use<> {
        let each = std::mem::take(&mut self.each).into_iter().flatten();
        (self.one.take().into_iter().chain(each)).flat_map(|m| [m.of, m.attrs])
    }
}

impl Made {
    /// Whether it is of a route from `peer` with `attrs`.
    fn is_of(&self, peer: IpAddr, family: AddressFamily, attrs: &Arc<AttrSet>) -> bool {
        Arc::ptr_eq(&self.of, attrs) && (self.peer, self.family) == (peer, family)
    }
}

/// What an input changes of how many routes a peer has, per family.
#[derive(Debug, Default)]
struct Counts {
    /// Routes added minus routes removed.
    all: FamilyMap<isize>,
    /// Held routes added minus held routes removed.
    held: FamilyMap<isize>,
    /// The same of those held for what import policy says of them.
    refused: FamilyMap<isize>,
    /// Minus the stale routes removed or replaced: a peer sends none.
    stale: FamilyMap<isize>,
}

impl Counts {
    /// Each of them, in the order they are declared.
    fn parts(&mut self) -> [&mut FamilyMap<isize>; 4] {
        [
            &mut self.all,
            &mut self.held,
            &mut self.refused,
            &mut self.stale,
        ]
    }
}

impl Scratch {
    /// Count `route`, added to the Adj-RIB-In of `family`.
    fn note_added(&mut self, family: AddressFamily, route: &Route) {
        *self.counts.all.or_default(family) += 1;
        if route.held.is_some() {
            *self.counts.held.or_default(family) += 1;
        }
        if route.held == Some(Held::Policy) {
            *self.counts.refused.or_default(family) += 1;
        }
    }

    /// Count `route`, removed from the Adj-RIB-In of `family`.
    fn note_removed(&mut self, family: AddressFamily, route: &Route) {
        *self.counts.all.or_default(family) -= 1;
        if route.held.is_some() {
            *self.counts.held.or_default(family) -= 1;
        }
        if route.held == Some(Held::Policy) {
            *self.counts.refused.or_default(family) -= 1;
        }
        if route.stale {
            *self.counts.stale.or_default(family) -= 1;
        }
    }

    /// Note that a route was past `limit` and not kept: like one import
    /// policy dropped, the peer has to send it again.
    fn note_discarded(&mut self, limit: PrefixLimit) {
        self.note_filtered(limit.family);
        if !self.discarded.contains(&limit) {
            self.discarded.push(limit);
        }
    }

    /// Note that `prefix`, from the peer at `from`, is ignored. The routes of one part of an
    /// UPDATE come one after the other, and are one report.
    ///
    /// Time: O(1).
    fn note_bogus(&mut self, from: (IpAddr, AddressFamily), prefix: Prefix) {
        self.input.refused += 1;
        if let Some(Output::BogusPrefixes {
            peer,
            family,
            routes,
            ..
        }) = self.ignored.last_mut()
            && (*peer, *family) == from
        {
            *routes += 1;
            return;
        }
        self.ignored.push(Output::BogusPrefixes {
            peer: from.0,
            family: from.1,
            routes: 1,
            first: prefix,
        });
    }

    /// Note that import policy dropped a route of `family`.
    fn note_filtered(&mut self, family: AddressFamily) {
        if !self.filtered.contains(&family) {
            self.filtered.push(family);
        }
    }

    /// Add what the routes added and removed came to to `state`'s
    /// counts, and the families import policy dropped routes of to its
    /// own, and start again from zero.
    fn count_into(&mut self, state: &mut PeerState) {
        for family in self.filtered.drain(..) {
            if !state.filtered.contains(&family) {
                state.filtered.push(family);
            }
        }
        let of_peer = [
            &mut state.adj_in_count,
            &mut state.adj_in_held,
            &mut state.adj_in_refused,
            &mut state.adj_in_stale,
        ];
        for (all, changes) in of_peer.into_iter().zip(self.counts.parts()) {
            for (family, d) in changes.iter_mut() {
                let n = all.or_default(family);
                *n = n.saturating_add_signed(std::mem::take(d));
            }
        }
        if state.input.off_link > 0 {
            // Reported before.
            self.off_link = None;
        }
        state.input.add(&std::mem::take(&mut self.input));
    }

    /// Add what was counted to `to`, and count from nothing again.
    fn move_counts(&mut self, to: &mut Counts) {
        for (to, from) in to.parts().into_iter().zip(self.counts.parts()) {
            for (family, d) in from.iter_mut() {
                *to.or_default(family) += std::mem::take(d);
            }
        }
    }

    /// Entries a buffer keeps room for between inputs: more than the
    /// largest UPDATE needs (a 65535-octet message holds about 16 000
    /// IPv4 prefixes), far fewer than an input that touches a whole
    /// table, such as a change of validation source, whose room would
    /// otherwise stay allocated (about 80 octets a destination).
    const KEEP: usize = 1 << 14;

    /// Give back the room an unusually large input left.
    fn trim(&mut self) {
        fn trim<T>(v: &mut Vec<T>) {
            if v.capacity() > Scratch::KEEP {
                v.shrink_to(Scratch::KEEP);
            }
        }
        trim(&mut self.dirty);
        trim(&mut self.order);
        trim(&mut self.released);
    }
}

impl Rib {
    /// An empty RIB for a speaker in `us` that accepts every route.
    #[must_use]
    pub fn new(us: impl Into<Ases>) -> Rib {
        Rib::with_policies(us, Box::new(AcceptAll))
    }

    /// An empty RIB for a speaker in `us` with the given policies.
    /// Validation is off ([`NullSource`]: every route `Disabled`) until
    /// [`Rib::validation_changed`] gives it a source, and nothing acts on
    /// the state beyond policy ([`Enforcement::Off`], [`Startup::Accept`],
    /// [`AspaMode::Off`]) until [`Rib::set_enforcement`],
    /// [`Rib::set_startup`] and [`Rib::set_aspa`] say otherwise. Every next hop resolves to itself until [`Rib::kernel`]
    /// gives the kernel's routing table.
    #[must_use]
    pub fn with_policies(us: impl Into<Ases>, policies: Box<dyn Policies>) -> Rib {
        let flows = Flows::new(policies.as_in_bird());
        Rib {
            shard: Shard::default(),
            locals: Locals::default(),
            awaited: Vec::new(),
            aggregates: Aggregates::default(),
            tables: FamilyMap::default(),
            s: Sessions {
                cx: Context {
                    us: us.into(),
                    router_id: None,
                    policies: Arc::new(Local::new(policies)),
                    names: Names::default(),
                    flows,
                    validation: Arc::new(NullSource),
                    has_old_states: false,
                    // RFC 8481 §5: "Absent specific operator
                    // configuration, policy MUST NOT be applied"; the
                    // daemon sets the configured mode.
                    acting: Acting {
                        ranking: Enforcement::Off.into(),
                        // RFC 6811 §2: no route leaves the decision process
                        // for its state "unless explicitly configured to do
                        // so"; the daemon sets the configured setting.
                        startup: Startup::Accept,
                    },
                },
                peers: Vec::new(),
                by_addr: HashMap::new(),
                path_senders: 0,
                backups: backup::Backups::default(),
                page: usize::MAX,
                multipath: Multipath::default(),
                several: PrefixMap::default(),
                hops_given: false,
                crossings: crossing::Crossings::default(),
                telling: igp::Telling::new(),
                deadlines: BinaryHeap::new(),
                damps: false,
                sweeps: BinaryHeap::new(),
                restart_timers: BinaryHeap::new(),
                deferral: FamilyMap::default(),
                clock: None,
                at: Now::default(),
                jitter: Jitter::new(0),
                nexthops: NextHops::default(),
                sids: sids::Sids::default(),
                services: None,
                chosen: None,
                room: Vec::new(),
                summaries: Arc::default(),
                moved: Vec::new(),
                validated_by: None,
                times: None,
                groups: None,
            },
            scratch: None,
            again: None,
            judged: None,
            restating: None,
        }
    }

    /// Have only the routes to the destinations of `shard`, of a table over several RIBs: what
    /// an UPDATE has of others' is passed by ([`shard::places`]), and so are the others of our
    /// own routes. To be called before there are any.
    pub fn set_shard(&mut self, shard: Shard) {
        self.shard = shard;
    }

    /// Which part of a table over several RIBs it has.
    #[must_use]
    pub fn shard(&self) -> Shard {
        self.shard
    }

    /// Have the limits of `addr`, which has just come up, count the routes of the other parts
    /// of the table as well (RFC 4271 §6.7).
    pub fn share_limits(&mut self, addr: IpAddr, joint: Arc<Joint>) {
        if let Some(id) = self.s.up_id(addr) {
            self.s.peer_mut(id).limits.shared = Some(shard::Common::new(joint));
        }
    }

    /// Seed the RFC 4271 §10 jitter of the advertisement intervals; zero,
    /// the default, applies none.
    pub fn set_jitter_seed(&mut self, seed: u64) {
        self.s.jitter = Jitter::new(seed);
        self.locals.set_jitter_seed(seed);
    }

    /// Our BGP Identifier. A route with it as its `ORIGINATOR_ID` is one
    /// we brought into the AS, sent back by a route reflector, and is
    /// ignored (RFC 4456 §8). Until it is set, no route is.
    pub fn set_router_id(&mut self, id: RouterId) {
        self.s.cx.router_id = Some(id);
    }

    /// Replace the policies, and send the peers in `reexport` (those
    /// whose export policy changed) what that changes: announcements for
    /// routes new or changed, withdrawals for routes no longer exported,
    /// found by exporting every best route under the old policies and the
    /// new, paced like any other change (RFC 4271 §9.2.1.1). The routes
    /// of the peers whose import policy changed meet it through
    /// [`Rib::reimport`], called after this, or as they arrive again.
    pub fn set_policies(
        &mut self,
        policies: Box<dyn Policies>,
        reexport: &[IpAddr],
        now: Instant,
        out: &mut impl Sink,
    ) {
        policies.checks_with(&self.s.cx.validation);
        let new = Arc::new(self.s.cx.policies.with_policies(policies));
        let old = std::mem::replace(&mut self.s.cx.policies, new);
        self.s.regroup();
        // Which routes share the traffic is up to what the kernel is to have.
        if self.s.multipath.enabled()
            && (old.filters_kernel() || self.s.cx.policies.filters_kernel())
        {
            self.share_all_again(out);
        }
        let past = Before {
            policies: old,
            validation: Arc::clone(&self.s.cx.validation),
        };
        self.export_again(&past, reexport, now, out);
    }

    /// Our AS.
    #[must_use]
    pub fn local_as(&self) -> Asn {
        self.s.cx.us.member
    }

    /// A session reached Established: remember the peer and send it the
    /// Loc-RIB for every negotiated family (RFC 4271 §9.2: the initial
    /// Adj-RIB-Out). These first advertisements are not held back. With
    /// Graceful Restart on, each family's table is followed by the
    /// End-of-RIB marker (RFC 4724 §4), and the routes kept from the
    /// peer's earlier session go on as stale where it says it preserved
    /// forwarding state, and are deleted where it does not (RFC 4724
    /// §4.2).
    pub fn peer_up(&mut self, mut info: PeerInfo, now: Instant, out: &mut impl Sink) {
        let addr = info.addr;
        if info.options.edge != Edge::None {
            self.ask_as_member(&info, out);
            info.turn_inward();
        }
        let families = info.families.clone();
        info.options.link_local = self.s.link_local(&info);
        info.options.other_addr = self.s.nexthops.other_addr(&info);
        (info.options.link, info.options.scope) = self.s.link(&info);
        // RFC 7313 §4: a peer that advertised Graceful Restart sends the
        // End-of-RIB of every family it exchanges (RFC 4724 §2), and a
        // `BoRR` for a family waits for it.
        let awaiting_end_of_rib = if info
            .enhanced_refresh
            .as_ref()
            .is_some_and(|e| e.peer_graceful_restart)
        {
            families.clone()
        } else {
            Vec::new()
        };
        let damper = info.damping.map(|by| Box::new(damping::Damper::new(by)));
        let members = (info.speaks(AddressFamily::ROUTE_TARGET))
            .then(|| Box::new(members::Members::awaited()));
        let mut wanted = FamilyMap::default();
        for (family, most) in &info.filters {
            wanted.insert(*family, orf::Wanted::new(*most));
        }
        let mut state = PeerState {
            neighbor: Neighbor::of(&info),
            info,
            disabled: Vec::new(),
            advertised: FamilyMap::default(),
            adj_in_count: FamilyMap::default(),
            few: Some(few::Few::default()),
            adj_in_held: FamilyMap::default(),
            adj_in_refused: FamilyMap::default(),
            adj_in_stale: FamilyMap::default(),
            chosen: FamilyMap::default(),
            pacing: FamilyMap::default(),
            behind: None,
            filtered: Vec::new(),
            sent: FamilyMap::default(),
            instead: FamilyMap::default(),
            leaving: false,
            stale: None,
            refreshing: Vec::new(),
            begun: Vec::new(),
            walks: Vec::new(),
            wanted,
            members,
            damper,
            awaiting_end_of_rib,
            input: InputCounters::default(),
            limits: Limits::default(),
        };
        // Those of a peer that is another AS now, or in our own, are not its routes.
        if let Some(id) = self.s.id(addr)
            && self.s.peer(id).leaving
            && !self.s.peer(id).neighbor.is_alike(&state.neighbor)
        {
            self.peer_down(addr, now, out);
        }
        // The routes the peer sent before stay in the tables under its
        // slot, which the new session takes over with their count.
        let retained = self.s.take_retained(addr);
        if let Some(old) = retained {
            state.adj_in_count = old.adj_in_count;
            state.few = old.few;
            state.adj_in_held = old.adj_in_held;
            state.adj_in_refused = old.adj_in_refused;
            state.adj_in_stale = old.adj_in_stale;
            state.chosen = old.chosen;
            state.stale = old.stale;
        }
        self.s.add(state);
        self.resume_stale(addr, now, out);
        self.await_filters(addr, now);
        for family in families {
            if !self.s.deferred(family) {
                self.start_family(addr, family, now, out);
            }
        }
        self.note_peer_up(addr, now, out);
    }

    /// The session left Established: forget the peer and its routes.
    /// Every family's table is searched, not only the negotiated ones: the
    /// peer may have sent routes of any family we advertised (RFC 4760
    /// §8), and none may outlive the session.
    pub fn peer_down(&mut self, addr: IpAddr, now: Instant, out: &mut impl Sink) {
        #[cfg(feature = "profiling")]
        let _span = bgpfc_prof::Timer::start(&bgpfc_prof::metrics::RIB_PEER_DOWN);
        let Some(id) = self.s.id(addr) else {
            // RFC 4724 §4.1: nothing waits for a peer that is gone, whether
            // or not its session ever came up.
            self.forget_waiting(addr, now, out);
            return;
        };
        self.s.tick(now);
        // Kept while its routes go, which export needs to tell apart.
        self.s.peer_mut(id).leaving = true;
        self.s.regroup();
        let mut leaving = Leaving::default();
        if self.leave_few(id, &mut leaving, out) {
            self.leave_all(id, &mut leaving, out);
        }
        self.s.remove(addr);
        self.s.backups.input(leaving.lacks_order, now);
        self.settle_next_hops(now, out);
        self.aggregate(now, out);
        self.follow_unicast(now, out);
        self.forget_waiting(addr, now, out);
    }

    /// Remove the routes of the peer `id` from every destination, looking at all there are.
    ///
    /// Time: O(n), n the destinations, as [`Rib::peer_down`].
    fn leave_all(&mut self, id: PeerId, leaving: &mut Leaving, out: &mut impl Sink) {
        // The FIB first, and the other peers some destinations later: until
        // it has another route, the traffic is lost. The kernel takes longer to
        // change a route than telling the peers does. That is the destinations
        // the peer was the best for, which say so without a look at their
        // routes.
        for (family, table) in self.tables.iter_mut() {
            table.retain_with(
                &mut self.s,
                |s, some| s.glance(id, some, true),
                |s, prefix, dest| {
                    dest.first_peer() != id || s.leave(id, (family, prefix), dest, leaving, out)
                },
            );
        }
        self.s.tell_all(leaving, out);
        self.s.emit(&mut leaving.batches, out);
        // Then its other routes, of every table: the slot is free for another
        // peer once this returns, so no route may still name it.
        for (family, table) in self.tables.iter_mut() {
            table.retain_with(
                &mut self.s,
                |s, some| s.glance(id, some, false),
                |s, prefix, dest| s.leave_ranked(id, (family, prefix), dest, leaving, out),
            );
        }
        self.s.tell_all(leaving, out);
        self.s.emit(&mut leaving.batches, out);
    }

    /// Change the prefix limits of peer `addr` (RFC 4271 §6.7), as a reload
    /// does. A family already over its new limit is handled as if the
    /// limit had just been exceeded.
    pub fn set_prefix_limits(
        &mut self,
        addr: IpAddr,
        mut limits: Vec<PrefixLimit>,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        let edge = self.s.peer(id).info.options.edge;
        for l in &mut limits {
            l.family = edge.inner(l.family);
        }
        self.s.regroup();
        let state = self.s.peer_mut(id);
        let old = std::mem::replace(&mut state.info.prefix_limits, limits);
        // Whoever says it last sees them all.
        self.s.say_counts(id);
        let state = self.s.peer_mut(id);
        let ends = |l: &&PrefixLimit| {
            matches!(l.over, Over::End { .. })
                && l.counted != Counted::Sent
                && state.counted(l) > l.max as usize
        };
        if let Some(limit) = state.info.prefix_limits.iter().find(ends).copied() {
            let mut scratch = self.scratch.take().unwrap_or_default();
            self.prefix_limit_exceeded(id, limit, &mut scratch, now, out);
            self.scratch = Some(scratch);
            return;
        }
        self.s.renew_limits(id, &old, out);
        self.send_held_back(now, out);
    }

    /// RFC 4271 §6.7 (b): the speaker "terminates the BGP connection with
    /// the neighbor". The routes the peer sent go at once, those of the
    /// UPDATE that crossed the limit included (in `scratch`), so none of
    /// them is passed on; the caller sends the Cease (RFC 4486 §4).
    fn prefix_limit_exceeded(
        &mut self,
        id: PeerId,
        limit: PrefixLimit,
        scratch: &mut Scratch,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let addr = self.s.peer(id).info.addr;
        self.s.peer_mut(id).leaving = true;
        self.s.regroup();
        for (f, table) in self.tables.iter_mut() {
            let (decide, nexthops) = self.s.split();
            drop_routes(decide, nexthops, table, f, id, scratch);
        }
        // The peer goes with its counts: what the removals added up to
        // must not carry over to the next UPDATE's peer.
        scratch.counts = Counts::default();
        let state = self.s.peer(id);
        let edge = state.info.options.edge;
        let is_first = (state.limits.shared.as_ref()).is_none_or(|s| s.joint.ends());
        if is_first {
            out.put(Output::PrefixLimitExceeded {
                peer: addr,
                limit: PrefixLimit {
                    family: edge.outer(limit.family),
                    ..limit
                },
            });
        }
        merge_all(&mut scratch.dirty, &mut scratch.order);
        self.finish(scratch, now, out);
        self.s.remove(addr);
        for o in scratch.ignored.drain(..) {
            out.put(o);
        }
    }

    /// A route refresh of `family` to `addr`, because the peer asked for it
    /// (RFC 2918 §4) or the operator did: resend the Adj-RIB-Out in full,
    /// held destinations as they are now. Every destination's interval
    /// restarts. On a session with Enhanced Route Refresh the routes are
    /// bracketed: a `BoRR` first, the whole Adj-RIB-Out, then an `EoRR`
    /// (RFC 7313 §4), which the peer takes to purge the routes of ours it
    /// has and we no longer send. A family that is not sent to the peer, or
    /// whose route selection is deferred (RFC 4724 §4.1), gets neither,
    /// which also keeps a `BoRR` from going before our End-of-RIB (RFC 7313
    /// §4).
    pub fn refresh(
        &mut self,
        addr: IpAddr,
        family: AddressFamily,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        let family = self.s.peer(id).info.options.edge.inner(family);
        // RFC 5291 §6: a request without filters also says that those sent
        // before are to be used.
        if self.heard(id, family, now, out) || !self.can_advertise(id, family) {
            return;
        }
        self.refilter(id, family, now, out);
        // RFC 7313 §4: "Before the speaker starts a route refresh that is
        // either initiated locally, or in response to a "normal route
        // refresh request" from the peer, the speaker MUST send a BoRR
        // message. After the speaker completes the re-advertisement of the
        // entire Adj-RIB-Out to the peer, it MUST send an EoRR message."
        let marked = self.s.peer(id).info.enhanced_refresh.is_some();
        self.send_table(id, Walk::again(family, marked), now, out);
    }

    /// Whether routes of `family` may be advertised to `id` now: it was
    /// negotiated, and (RFC 4724 §4.1) route selection is not deferred for
    /// it; the end of the deferral sends it all.
    fn can_advertise(&self, id: PeerId, family: AddressFamily) -> bool {
        self.s.peer(id).info.speaks(family)
            && !self.s.deferred(family)
            && !self.s.awaits_filter(id, family)
            && !self.s.awaits_members(id, family)
    }

    /// Bring the paths peer `id` has of `family` up to date with the
    /// Loc-RIB, every destination, paced like any other change (RFC 7911
    /// §5, RFC 4271 §9.2.1.1).
    fn resync_paths(&mut self, id: PeerId, family: AddressFamily, out: &mut impl Sink) {
        // RFC 4724 §4.1: nothing is sent while route selection is deferred.
        if self.s.deferred(family) {
            return;
        }
        let mut batch = Batch::default();
        if let Some(table) = self.tables.get(family) {
            for (prefix, dest) in table.iter() {
                self.s
                    .sync_paths(id, family, prefix, Some(dest), Sync::Change, &mut batch);
            }
        }
        self.s.send(id, family, batch, out);
    }

    /// Change how many paths of a prefix peer `addr` is sent, per family
    /// (RFC 7911 §5), as a reload does: what the change adds is announced
    /// and what it takes away withdrawn. Only the number can change on a
    /// running session; the families were negotiated in the OPEN, so a
    /// family not sent paths of already is left alone.
    pub fn set_add_path_limits(
        &mut self,
        addr: IpAddr,
        limits: &[(AddressFamily, PathLimit)],
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        let mut changed = Vec::new();
        for (family, current) in &mut self.s.peer_mut(id).info.add_path_send {
            if let Some((_, new)) = limits.iter().find(|(f, _)| f == family)
                && new != current
            {
                *current = *new;
                changed.push(*family);
            }
        }
        self.s.tick(now);
        for family in changed {
            self.resync_paths(id, family, out);
        }
    }

    /// Change the `MinRouteAdvertisementIntervalTimer` of peer `addr`
    /// (RFC 4271 §9.2.1.1). Held destinations move to the new end of
    /// their interval, and go out now if that has passed.
    pub fn set_advertisement_interval(
        &mut self,
        addr: IpAddr,
        interval: Duration,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        self.s.regroup();
        let pace_now = self.s.tick(now);
        let Sessions {
            peers,
            deadlines,
            jitter,
            ..
        } = &mut self.s;
        let Some(state) = peers[id.index()].as_mut() else {
            return;
        };
        if state.info.advertisement_interval == interval {
            return;
        }
        state.info.advertisement_interval = interval;
        let mut pace = Pace {
            interval,
            is_behind: state.behind.is_some(),
            now: pace_now,
            jitter,
        };
        for (family, pacing) in state.pacing.iter_mut() {
            for (prefix, at) in pacing.reschedule(&mut pace) {
                if pacing.queue(prefix, at) {
                    deadlines.push(Reverse(Deadline {
                        at,
                        peer: id,
                        family,
                    }));
                }
            }
        }
        self.flush(now, out);
    }

    /// When [`Rib::flush`] next has something to do, if ever: the owner
    /// calls it then. Stale wake-ups make this early at worst, never late.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        let restart = self.s.restart_timers.peek().map(|Reverse(t)| t.at);
        let pacing = self.s.clock.and_then(|clock| {
            let release = self.s.deadlines.peek().map(|Reverse(d)| d.at);
            let sweep = self.s.sweeps.peek().map(|Reverse((at, ..))| *at);
            clock.instant(release.into_iter().chain(sweep).min()?)
        });
        let ours = (self.locals.next_deadline().into_iter())
            .chain(self.filter_deadline())
            .chain(self.damping_deadline())
            .chain(self.s.backups.next_deadline());
        restart.into_iter().chain(pacing).chain(ours).min()
    }

    /// Send what the interval held back and may go out by `now`: for each
    /// such destination, the route it has now, if that differs from what
    /// the peer has (RFC 4271 §9.2.1.1). Every Loc-RIB change, whatever
    /// caused it, is offered to each peer's pacing; what it holds back
    /// comes out here.
    pub fn flush(&mut self, now: Instant, out: &mut impl Sink) {
        // RFC 4724 §4: the time a session has to come back in, the time
        // stale routes are kept and the time route selection is deferred.
        self.expire_restart(now, out);
        self.expire_awaited(now, out);
        if self.damping_deadline().is_some_and(|at| at <= now) {
            self.release_damped(now, out);
        }
        self.flush_locals(now, out);
        self.rank_more(now);
        if self.s.clock.is_none() {
            return;
        }
        let now = self.s.tick(now);
        self.release_due(now, out);
        // After the releases, so that a second they open and close is
        // sorted at once.
        self.s.sweep(now);
    }

    /// Send what the interval held back and may go out by `now`.
    fn release_due(&mut self, now: Now, out: &mut impl Sink) {
        let mut due = Vec::new();
        while let Some(Reverse(d)) = self.s.deadlines.peek()
            && d.at <= now.floor
        {
            due.push(*d);
            self.s.deadlines.pop();
        }
        if due.is_empty() {
            return;
        }
        shrink_heap(&mut self.s.deadlines);
        // One batch per peer and family, so that what is released together
        // is packed together (RFC 4271 §9.2).
        due.sort_unstable_by_key(|d| (d.peer.0, d.family, d.at));
        for group in due.chunk_by(|a, b| a.peer == b.peer && a.family == b.family) {
            let (id, family) = (group[0].peer, group[0].family);
            if self.s.peers.get(id.index()).is_none_or(Option::is_none) {
                continue;
            }
            let mut batch = Batch::default();
            let paths = self.s.peer(id).info.path_limit(family).is_some();
            for d in group {
                let pacing = self.s.peer_mut(id).pacing.get_mut(family);
                for prefix in pacing.map_or_default(|p| p.due(d.at)) {
                    let Some(held) = self.s.wake(id, family, prefix, d.at) else {
                        continue;
                    };
                    let dest = self.tables.get(family).and_then(|t| t.get(prefix));
                    if paths {
                        // RFC 7911 §5: the paths the destination has now.
                        self.s
                            .sync_paths(id, family, prefix, dest, Sync::Release, &mut batch);
                        continue;
                    }
                    let after = self.s.choose(id, family, prefix, dest);
                    self.s.release(id, family, prefix, held, after, &mut batch);
                }
            }
            if let Some(pacing) = self.s.peer_mut(id).pacing.get_mut(family) {
                pacing.compact();
            }
            self.s.send(id, family, batch, out);
        }
    }

    /// What the RIB knows about peer `addr`, if it is up.
    #[must_use]
    pub fn peer(&self, addr: IpAddr) -> Option<&PeerInfo> {
        self.s.up_id(addr).map(|id| &self.s.peer(id).info)
    }

    /// What comes next is a part of an UPDATE that other parts of the table have as well, with
    /// which `common` is shared, or, with `None`, no such.
    ///
    /// Time: O(1).
    pub fn set_common(&mut self, common: Option<Arc<Common>>) {
        self.s.nexthops.pool.set_common(common);
    }

    /// An UPDATE from `addr`: disable the families its incorrect MP
    /// attributes named (RFC 4760 §7), apply its withdrawals and
    /// announcements to the Adj-RIB-In, rerun the decision process for the
    /// destinations touched, and produce the FIB changes and UPDATEs that
    /// follow, after an [`Output::InvalidNextHop`] for each part of the
    /// UPDATE whose routes were ignored. Routes of a family we did not
    /// advertise to the peer are ignored (RFC 4760 §8).
    pub fn update(
        &mut self,
        addr: IpAddr,
        update: &DecodedUpdate,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        if self.s.services.is_some()
            && let Some(imported) = services::Services::take(&self.s.peer(id).info, update)
        {
            self.take_all(id, imported, now, out);
            return;
        }
        if self.s.peer(id).info.options.edge == Edge::None {
            // Destinations that are no IP prefixes are all in the first part.
            let numbered = (self.shard.index == 0).then(|| self.numbered(update));
            self.take(id, numbered.flatten().as_ref().unwrap_or(update), now, out);
            return;
        }
        let edge = self.s.peer(id).info.options.edge;
        if let Edge::Labeled { .. } = edge {
            // What has other families beside those is as from any other neighbor.
            let changed = match edge.unlabeled(update) {
                Some(unlabeled) => Some(unlabeled),
                None => self.numbered(update),
            };
            self.take(id, changed.as_ref().unwrap_or(update), now, out);
            return;
        }
        let imported = self.s.cx.names.import(update);
        self.take_all(id, imported, now, out);
    }

    /// The UPDATEs `imported` that one of the peer `id` has become.
    fn take_all(
        &mut self,
        id: PeerId,
        imported: edge::Imported,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let addr = self.s.peer(id).info.addr;
        if let Some((family, routes)) = imported.unusable {
            out.put(Output::BadTunnels {
                peer: addr,
                family,
                routes,
            });
        }
        for update in imported.updates {
            if self.s.up_id(addr).is_some() {
                self.take(id, &update, now, out);
            }
        }
    }

    /// The UPDATE `update` of the peer `id`, whose destinations are the RIB's.
    fn take(&mut self, id: PeerId, update: &DecodedUpdate, now: Instant, out: &mut impl Sink) {
        let addr = self.s.peer(id).info.addr;
        let mut scratch = self.scratch.take().unwrap_or_default();
        scratch.damps = self.s.peer(id).damper.is_some();
        self.note_few(id, update);
        let over = self.apply(id, update, &mut scratch);
        if let Some(limit) = over.or_else(|| self.s.say_counts(id)) {
            self.prefix_limit_exceeded(id, limit, &mut scratch, now, out);
        } else {
            for o in scratch.ignored.drain(..) {
                out.put(o);
            }
            if let Some((family, prefix, next_hop)) = scratch.off_link.take() {
                out.put(Output::OffLinkNextHop {
                    peer: addr,
                    family,
                    prefix,
                    next_hop,
                });
            }
            // One that flapped too much changes once more, to a held one.
            let suppressed = scratch.damps && self.note_flaps(id, now, &mut scratch);
            if update.message.path_ids.is_some() || !scratch.discarded.is_empty() || suppressed {
                // RFC 7911 §3: several paths of one prefix may be in one
                // UPDATE, and so a destination may change more than twice; as
                // it may when a route past a limit goes as it has come.
                merge_all(&mut scratch.dirty, &mut scratch.order);
            } else {
                merge_repeats(&mut scratch.dirty, scratch.withdrawn, &mut scratch.order);
            }
            self.finish(&mut scratch, now, out);
            self.s.check_limits(id, &scratch.discarded, out);
            scratch.discarded.clear();
            if concerns(update, AddressFamily::ROUTE_TARGET) {
                self.follow_members(id, now, out);
            }
        }
        scratch.flaps.clear();
        scratch.damps = false;
        self.scratch = Some(scratch);
        for (_, table) in self.tables.iter_mut() {
            table.tidy();
        }
    }

    /// `update` with its destinations numbered, if they are no IP prefixes.
    fn numbered(&mut self, update: &DecodedUpdate) -> Option<DecodedUpdate> {
        let Rib {
            tables, s, locals, ..
        } = self;
        if s.cx.names.is_untidy() {
            let peers = s.peers.iter().flatten();
            let minded: HashSet<Prefix> = peers.flat_map(PeerState::minded).collect();
            let own = &locals.objects();
            s.cx.names.sweep(|family, p| {
                minded.contains(&p)
                    || own.contains(&p)
                    || tables.get(family).is_some_and(|t| t.get(p).is_some())
            });
            let names = &s.cx.names;
            s.cx.flows.sweep(|p| names.key(p).is_some());
        }
        s.cx.names.read(update)
    }

    /// The destinations that are no IP prefixes, to say what one is.
    #[must_use]
    pub fn names(&self) -> &Names {
        &self.s.cx.names
    }

    /// Apply an UPDATE's family disables, withdrawals, then
    /// announcements, to the Adj-RIB-In, and run Phase 2 for each
    /// destination as it changes. The RFC 4271 §6.7 prefix limit that ends
    /// the session, if the UPDATE took the peer past one: the rest of it is
    /// not applied.
    fn apply(
        &mut self,
        id: PeerId,
        update: &DecodedUpdate,
        scratch: &mut Scratch,
    ) -> Option<PrefixLimit> {
        // RFC 4760 §7, before anything else in the UPDATE, so that none of
        // the disabled family's routes in it counts either (RFC 7606 §3 h:
        // the strongest approach wins).
        for d in &update.disabled {
            self.disable_family(id, d.family, scratch);
        }
        self.apply_withdrawals(id, update, scratch);
        self.apply_announcements(id, update, scratch)
    }

    /// The withdrawals of an UPDATE.
    fn apply_withdrawals(&mut self, id: PeerId, update: &DecodedUpdate, scratch: &mut Scratch) {
        let m = &update.message;
        // Most have none.
        if m.withdrawn.is_empty() && m.mp_unreach.is_none() && update.treated_as_withdraw.is_none()
        {
            scratch.withdrawn = scratch.dirty.len();
            return;
        }
        // Kept apart while the peer is only looked at.
        let mut rejected = std::mem::take(&mut self.s.peer_mut(id).limits.rejected);
        let (decide, nexthops) = self.s.split();
        // invariant: ids are only handed out for occupied slots.
        let state = decide.peers[id.index()].as_ref().unwrap();
        let unused = |family| state.ignores(family);
        // RFC 7911 §5: a withdrawal names a path by its prefix and
        // identifier (zero where the family has none); "If a BGP speaker
        // receives a message to withdraw a prefix with a Path Identifier
        // not seen before, it SHOULD silently ignore it", which finding no
        // such route does.
        let shard = self.shard;
        let mut ahead = Ahead::new(update.withdrawn_paths().map(|(_, p, _)| p), shard);
        for (family, prefix, path) in update.withdrawn_paths().filter(|(_, p, _)| shard.has(*p)) {
            ahead.go_on(self.tables.get(family), &nexthops.pool);
            #[cfg(feature = "profiling")]
            let _span = bgpfc_prof::Timer::start(&bgpfc_prof::metrics::RIB_REMOVE);
            if unused(family) {
                continue;
            }
            scratch.input.withdrawn += 1;
            if let Some(rejected) = rejected.get_mut(family) {
                rejected.remove(&(prefix, path.0));
            }
            let from = (id, path.0);
            let was_there = self.tables.get_mut(family).is_some_and(|table| {
                withdraw(decide, nexthops, table, family, prefix, from, scratch)
            });
            scratch.input.withdrawn_in_vain += u64::from(!was_there);
        }
        scratch.withdrawn = scratch.dirty.len();
        self.s.peer_mut(id).limits.rejected = rejected;
    }

    /// The announcements of an UPDATE, up to the prefix limit that ends the
    /// session.
    fn apply_announcements(
        &mut self,
        id: PeerId,
        update: &DecodedUpdate,
        scratch: &mut Scratch,
    ) -> Option<PrefixLimit> {
        // Kept apart while the peer is only looked at.
        let mut rejected = std::mem::take(&mut self.s.peer_mut(id).limits.rejected);
        let (cx, decide, nexthops) = self.s.split_context();
        // invariant: ids are only handed out for occupied slots.
        let state = decide.peers[id.index()].as_ref().unwrap();
        let info = &state.info;
        let (mut exceeded, shard) = (None, self.shard);
        'parts: for part in attrs::announced(update) {
            let (family, prefixes, path_ids) = (part.family, part.prefixes, part.ids);
            if state.ignores(family) {
                continue;
            }
            match shard.count(prefixes) {
                0 => continue,
                // invariant: an UPDATE has no more than 65535 octets.
                n => scratch.input.announced += n as u64,
            }
            let attrs = match admit(cx, &mut nexthops.pool, info, &update.message, part) {
                Ok(attrs) => attrs,
                Err(refused) => {
                    let table = self.tables.get_mut(family);
                    let of = (family, shard::those(prefixes, path_ids, shard), id);
                    refused.apply((decide, nexthops, table), info, of, scratch);
                    continue;
                }
            };
            // RFC 6811 §2: "When a BGP speaker receives an UPDATE from a
            // neighbor, it SHOULD perform a lookup as described above for
            // each of the Routes in the UPDATE message", and "The
            // validation state of the Route MUST be set to reflect the
            // result of the lookup." The origin is that of the AS_PATH as
            // received, which the decoder has already merged with AS4_PATH
            // (RFC 6793 §4.2.3), so that a two-octet peer's route does not
            // seem to come from AS_TRANS. Every route of this part of the
            // UPDATE has the same path, and so the same origin.
            let part = Part {
                family,
                peer: id,
                aspa: verdict_on_path(&*cx.validation, cx.acting.ranking.aspa, info, &attrs),
                origin: RouteOrigin::from_as_path(&attrs.as_path(), cx.us.outside),
                attrs: &attrs,
                damper: state.damper.as_deref(),
            };
            let limits = [Counted::Kept, Counted::Accepted].map(|c| info.limit(c, family));
            let limited = limits.iter().any(Option::is_some);
            let all = info.limit(Counted::Received, family);
            let each = prefixes.iter().copied().enumerate();
            let mut ahead = Ahead::new(prefixes.iter().copied(), shard);
            for (k, prefix) in each.filter(|(_, p)| shard.has(*p)) {
                ahead.go_on(self.tables.get(family), &nexthops.pool);
                let path = path_at(path_ids, k);
                // RFC 4271 §6.3: "the prefix SHOULD be ignored", whatever policy says. There is
                // no route to it from before that would have to go: none is ever kept.
                if family.is_unicast() && prefix.is_bogus() {
                    scratch.note_bogus((info.addr, family), prefix);
                    continue;
                }
                let counted = |l: PrefixLimit| state.counted_with(&l, &scratch.counts);
                let before = limited.then(|| limits.map(|l| l.map(counted)));
                let kept = receive(
                    cx,
                    (decide, &mut *nexthops),
                    &mut self.tables,
                    info,
                    &part,
                    (prefix, path),
                    scratch,
                );
                // Most neighbors have none.
                for (limit, before) in before.into_iter().flat_map(|b| limits.into_iter().zip(b)) {
                    // A limit is about new routes: one that takes the place of another passes.
                    let (Some(limit), Some(before)) = (limit, before) else {
                        continue;
                    };
                    let count = state.counted_with(&limit, &scratch.counts);
                    match limits::past(limit, count) {
                        Past::End if count > before => exceeded = exceeded.or(Some(limit)),
                        Past::Discard if count > before => {
                            if let Some(table) = self.tables.get_mut(family) {
                                let from = (id, path);
                                withdraw(decide, nexthops, table, family, prefix, from, scratch);
                            }
                            scratch.note_discarded(limit);
                        }
                        Past::Nothing | Past::End | Past::Discard => {}
                    }
                }
                if let Some(all) = all {
                    let rejected = rejected.or_default(family);
                    let route = (prefix, path);
                    if state.is_past_received(all, rejected, &scratch.counts, route, kept) {
                        exceeded = Some(all);
                    }
                }
                if exceeded.is_some() {
                    scratch.released.push(attrs);
                    break 'parts;
                }
            }
            scratch.released.push(attrs);
        }
        let state = self.s.peer_mut(id);
        state.limits.rejected = rejected;
        scratch.count_into(state);
        exceeded
    }

    /// RFC 4760 §7: an incorrect MP attribute from `id` for `family`.
    /// The speaker "MUST delete all the BGP routes received from that
    /// neighbor whose AFI/SAFI is the same", and "SHOULD ignore all the
    /// subsequent routes with that AFI/SAFI received over that session":
    /// the family stays disabled until the peer goes down.
    fn disable_family(&mut self, id: PeerId, family: AddressFamily, scratch: &mut Scratch) {
        let state = self.s.peer_mut(id);
        if state.ignores(family) {
            // Disabled already, or none that we take of it: nothing of it is held. The numbers of
            // families that there are not are not to be kept, as there are millions.
            return;
        }
        state.disabled.push(family);
        state.adj_in_count.insert(family, 0);
        state.adj_in_held.insert(family, 0);
        state.adj_in_refused.insert(family, 0);
        state.adj_in_stale.insert(family, 0);
        state.limits.rejected.remove(family);
        if let Some(table) = self.tables.get_mut(family) {
            let (decide, nexthops) = self.s.split();
            drop_routes(decide, nexthops, table, family, id, scratch);
        }
        // The counts are zero now, whatever the removals added up to.
        for n in scratch.counts.parts() {
            n.insert(family, 0);
        }
        // RFC 7313 §4: a refresh of the family begun earlier has no stale
        // routes left to remove, so the time allowed for its `EoRR` has
        // nothing to wait for. The refresh itself stays begun: its `EoRR`
        // is not one without a `BoRR`.
        if let Some(r) = self
            .s
            .peer_mut(id)
            .refreshing
            .iter_mut()
            .find(|r| r.family == family)
        {
            r.expires = None;
            self.s.cancel_refresh_timers(id, Some(family));
        }
    }

    /// Phase 3 for every destination whose best route an input changed,
    /// then the UPDATEs that follow; release what the input let go of.
    fn finish(&mut self, scratch: &mut Scratch, now: Instant, out: &mut impl Sink) {
        self.s.tick(now);
        let lacks_order = std::mem::take(&mut scratch.lacks_order);
        self.s.backups.input(lacks_order, now);
        self.note_times(scratch, now);
        // The destination as it is now, for the peers sent several paths of
        // it and the FIB, if it gets several; nothing to look up if neither
        // does.
        let look = self.s.follows_more();
        let tables = &self.tables;
        let dest = |d: &Dirty| {
            let table = look.then(|| tables.get(d.family)).flatten();
            table.and_then(|t| t.get(d.prefix))
        };
        // Traffic first: what the peers are told, each of them, takes many
        // times as long.
        for d in scratch.dirty.iter().filter(|d| !d.merged) {
            self.s.note_chosen(d.family, d.old.as_ref(), d.new.as_ref());
            // RFC 4724 §4.1: while route selection is deferred, the speaker
            // "has no routes to advertise to its peers and no routes to
            // update the forwarding state"; the end of the deferral brings
            // both up to date from the tables as they are then.
            if !self.s.deferred(d.family) {
                let change = (d.old.as_ref(), d.new.as_ref());
                self.s.forward(d.family, d.prefix, change, dest(d), out);
            }
        }
        for d in scratch.dirty.iter().filter(|d| !d.merged) {
            if !self.s.deferred(d.family) {
                let change = (d.old.as_ref(), d.new.as_ref());
                (self.s).tell(d.family, d.prefix, change, dest(d), &mut scratch.batches);
            }
        }
        self.s.emit(&mut scratch.batches, out);
        let memberships = (scratch.dirty.iter()).any(|d| d.family == AddressFamily::ROUTE_TARGET);
        scratch.dirty.clear();
        for a in scratch.released.drain(..).chain(scratch.made.take()) {
            self.s.nexthops.pool.release(a);
        }
        self.s.nexthops.pool.end_again();
        scratch.trim();
        self.settle_next_hops(now, out);
        self.send_held_back(now, out);
        self.aggregate(now, out);
        self.follow_unicast(now, out);
        if memberships {
            self.follow_all_members(now, out);
        }
    }

    /// The Loc-RIB of `family`, best routes in prefix order.
    pub fn loc_rib(&self, family: AddressFamily) -> impl Iterator<Item = (Prefix, RouteRef<'_>)> {
        self.loc_rib_after(family, None)
    }

    /// The Loc-RIB of `family` after `from`, in prefix order: a long
    /// listing taken a part at a time.
    pub fn loc_rib_after(
        &self,
        family: AddressFamily,
        from: Option<Prefix>,
    ) -> impl Iterator<Item = (Prefix, RouteRef<'_>)> {
        self.tables
            .get(family)
            .into_iter()
            .flat_map(move |t| t.after(from))
            .filter_map(move |(p, d)| d.best().map(|r| (p, self.s.route_ref(family, r, d.id(0)))))
    }

    /// The candidate routes to `prefix`, the best first: those import
    /// policy accepted, with the attributes it gave them. The routes the
    /// Adj-RIB-In holds for their validation state or their next hop
    /// ([`Held`]) are not among them.
    #[must_use]
    pub fn candidates(&self, family: AddressFamily, prefix: Prefix) -> Vec<RouteRef<'_>> {
        let Some(dest) = self.tables.get(family).and_then(|t| t.get(prefix)) else {
            return Vec::new();
        };
        dest.iter()
            .take(dest.candidates())
            .map(|(r, id)| self.s.route_ref(family, r, id))
            .collect()
    }

    /// Every route the Adj-RIBs-In hold for `prefix`: the candidates, the
    /// best first, then the routes held for their validation state or
    /// their next hop, each with why ([`RouteRef::held`]).
    #[must_use]
    pub fn routes(&self, family: AddressFamily, prefix: Prefix) -> Vec<RouteRef<'_>> {
        let Some(dest) = self.tables.get(family).and_then(|t| t.get(prefix)) else {
            return Vec::new();
        };
        let mut in_use = self.s.in_use(prefix, dest);
        if in_use.len() < 2 {
            in_use.clear();
        }
        dest.iter()
            .map(|(r, id)| RouteRef {
                shared: in_use.iter().any(|(u, _)| std::ptr::eq(*u, r)),
                ..self.s.route_ref(family, r, id)
            })
            .collect()
    }

    /// The Adj-RIBs-In of `family` after `from`, in prefix order: the
    /// destinations a part at a time, each with every route [`Rib::routes`]
    /// has for it. The routes import policy rejected are not kept.
    pub fn adj_ribs_in_after(
        &self,
        family: AddressFamily,
        from: Option<Prefix>,
    ) -> impl Iterator<Item = (Prefix, impl Iterator<Item = RouteRef<'_>>)> {
        self.tables
            .get(family)
            .into_iter()
            .flat_map(move |t| t.after(from))
            .map(move |(p, d)| {
                let routes = d.iter().map(move |(r, id)| self.s.route_ref(family, r, id));
                (p, routes)
            })
    }

    /// Every route of `family` the Adj-RIBs-In hold for its validation
    /// state or its next hop and that is no candidate, in prefix order.
    pub fn held(&self, family: AddressFamily) -> impl Iterator<Item = (Prefix, RouteRef<'_>)> {
        self.held_after(family, None)
    }

    /// [`Rib::held`] for the destinations after `from`: a long listing
    /// taken a part at a time, each part starting where the last ended.
    pub fn held_after(
        &self,
        family: AddressFamily,
        from: Option<Prefix>,
    ) -> impl Iterator<Item = (Prefix, RouteRef<'_>)> {
        self.tables
            .get(family)
            .into_iter()
            .flat_map(move |t| t.after(from))
            .flat_map(move |(p, d)| {
                d.iter()
                    .skip(d.candidates())
                    .map(move |(r, id)| (p, self.s.route_ref(family, r, id)))
            })
    }

    /// What the validation state does to a route's use beyond policy.
    #[must_use]
    pub fn enforcement(&self) -> Enforcement {
        self.s.cx.acting.ranking.enforcement
    }

    /// What the ASPA verdict does to a route's use.
    #[must_use]
    pub fn aspa(&self) -> AspaMode {
        self.s.cx.acting.ranking.aspa
    }

    /// What a route not validated yet does: used, or held.
    #[must_use]
    pub fn startup(&self) -> Startup {
        self.s.cx.acting.startup
    }

    /// Every destination's hop, as the FIB wants it: IPv4 unicast, then
    /// IPv6 unicast, each in prefix order, so in one prefix order
    /// throughout (what `bgpfc_fib::Routes::merge` takes). A best route's
    /// next hop always resolves.
    pub fn fib_routes(&self) -> impl Iterator<Item = (Prefix, Hops)> {
        self.fib_routes_after(None)
    }

    /// [`Rib::fib_routes`] after `from`.
    pub fn fib_routes_after(&self, from: Option<Prefix>) -> impl Iterator<Item = (Prefix, Hops)> {
        self.with_hops(
            [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST]
                .into_iter()
                .filter_map(|f| self.tables.get(f))
                .flat_map(move |t| t.after(from)),
        )
    }

    /// [`Rib::fib_routes`] of `family` alone.
    pub fn fib_routes_of(&self, family: AddressFamily) -> impl Iterator<Item = (Prefix, Hops)> {
        self.with_hops(
            self.tables
                .get(family)
                .into_iter()
                .flat_map(|t| t.after(None)),
        )
    }

    /// The hop of each of `routes` that has a best route.
    fn with_hops<'a>(
        &'a self,
        routes: impl Iterator<Item = (Prefix, Dest<'a>)>,
    ) -> impl Iterator<Item = (Prefix, Hops)> {
        // The routes of one peer share their next hop: one lookup for a
        // run of them.
        let mut last: Option<(Target, Option<Hop>)> = None;
        routes.filter_map(move |(p, d)| {
            let asked = |hops| {
                let of = (p.family(), p);
                let hops = self.s.to_kernel(of, &self.s.best(d)?, Some(hops))?;
                Some((p, hops))
            };
            if let Some(hops) = self.s.several.get(p) {
                return asked(hops.clone());
            }
            if let Some(hops) = d
                .best()
                .and_then(|b| multipath::came_with(self.s.pool().attrs(b)))
            {
                return asked(hops);
            }
            let key = self.s.pool().next_hop(d.best()?);
            let hop = match last {
                Some((k, hop)) if k == key => hop,
                _ => {
                    let hop = self.s.nexthops.current_hop(key);
                    last = Some((key, hop));
                    hop
                }
            };
            asked(Hops::One(hop?))
        })
    }

    /// Give labels of `range` to where routes lead, for neighbors that have them with labels
    /// ([`Edge::Labeled`]). Before any neighbor comes.
    ///
    /// Time: O(1).
    pub fn set_labels(&mut self, range: std::ops::RangeInclusive<bgpfc_wire::vpn::Label>) {
        self.s.nexthops.set_labels(range);
    }

    /// How many destinations there are, IPv4 ones and others.
    ///
    /// Time: O(1).
    fn destinations_held(&self) -> (usize, usize) {
        let of = |(v4, v6), t: &Table| {
            let (more_v4, more_v6) = t.lens();
            (v4 + more_v4, v6 + more_v6)
        };
        self.tables.values().fold((0, 0), of)
    }

    /// The destinations that `shifts` concerns, in prefix order, each once.
    ///
    /// Time: O(m), m of them, amortized, and O(m log m) for several next hops or one that many
    /// go through.
    fn through(&mut self, shifts: &[(Target, Shift)]) -> (Vec<Ipv4Key>, Vec<Prefix>) {
        let mut more = (Vec::new(), Vec::new());
        let all = self.destinations_held();
        if let Some(mut sought) = self.s.nexthops.unlisted(shifts, all) {
            for (prefix, dest) in self.tables.values().flat_map(Table::unordered) {
                if self.s.nexthops.seek(&mut sought, prefix, dest) {
                    match Ipv4Key::new(prefix) {
                        Some(k) => more.0.push(k),
                        None => more.1.push(prefix),
                    }
                }
            }
            self.s.nexthops.relist(sought, all);
        }
        self.s.nexthops.destinations(shifts, more)
    }

    /// The end of an input: [`NextHops::settle`], and what changed of our labels.
    fn settle_next_hops(&mut self, now: Instant, out: &mut impl Sink) {
        self.follow_sids(out);
        let all = self.destinations_held();
        self.s.nexthops.settle(now, all);
        let (changes, wanting) = self.s.nexthops.label_changes();
        for (label, hop) in changes {
            out.put(Output::Label { label, hop });
        }
        if wanting | std::mem::take(&mut self.s.nexthops.fecs.wanting) {
            out.put(Output::OutOfLabels);
        }
        self.follow_labels(now, out);
    }

    /// Give the routes of `labelers` labels, as each asks for, from now on. Those that are here
    /// already and have none, or one of a range that is not used any more, are to come anew.
    ///
    /// Time: O(n p), n the labels, p the labelers.
    pub fn set_labelers(&mut self, labelers: Vec<fec::Labeler>, now: Instant, out: &mut impl Sink) {
        self.s.nexthops.fecs.set(labelers);
        self.follow_labels(now, out);
    }

    /// How many labels are given out of the range from the first to before the second of
    /// `range`, and the last one that is taken of those there, out of whichever range.
    ///
    /// Time: O(n), n the labels.
    #[must_use]
    pub fn labels_given(&self, range: (u32, u32)) -> (usize, Option<u32>) {
        self.s.nexthops.fecs.taken(range)
    }

    /// Have the routes to our labels be as the routes are that have them.
    ///
    /// Time: O(n), n the labels that changed.
    fn follow_labels(&mut self, now: Instant, out: &mut impl Sink) {
        let labels = self.s.nexthops.fecs.take_changed();
        if labels.is_empty() {
            return;
        }
        let names = &mut self.s.cx.names;
        let fecs = &self.s.nexthops.fecs;
        let change = |label: u32| {
            let to = names.number_of(AddressFamily::LABELS, label.to_be_bytes().into());
            (LocalSource::Labeled, to, 0, fecs.route(label))
        };
        let changes = labels.into_iter().map(change).collect();
        self.apply_own(changes, now, out);
    }

    /// The RIB is that of `vrf`, of a VPN. Before any neighbor comes.
    ///
    /// Time: O(1).
    pub fn set_vrf(&mut self, vrf: edge::Vrf) {
        self.s.cx.names.set_vrf(vrf);
    }

    /// Tell a neighbor in the VPN which routes are for us (RFC 4684 §3), if it wants to know.
    fn ask_as_member(&self, info: &PeerInfo, out: &mut impl Sink) {
        let family = AddressFamily::ROUTE_TARGET;
        let Some(vrf) = (self.s.cx.names.vrf()).filter(|_| info.speaks(family)) else {
            return;
        };
        out.put(match vrf.ask(self.s.cx.us.member, info) {
            Ok(messages) => Output::Send {
                peer: info.addr,
                messages,
            },
            Err(error) => Output::EncodeFailed {
                peer: info.addr,
                error,
            },
        });
    }

    /// [`Rib::kernel`] for `table`: that of the routes of the RIB, or, for the RIB of a VRF, the
    /// main one, where the next hops are found of the routes that came with a label or a SID.
    ///
    /// Time: as [`Rib::kernel`].
    pub fn kernel_table(
        &mut self,
        table: KernelTable,
        update: KernelUpdate,
        now: Instant,
        out: &mut impl Sink,
    ) {
        match table {
            KernelTable::Own => self.kernel(update, now, out),
            KernelTable::Core => {
                let shifts = self.s.nexthops.update(table, update);
                self.next_hops_moved(&shifts, now, out);
            }
        }
    }

    /// A change of the kernel's routing table, or the whole table
    /// (RFC 4271 §9.1.2): apply it to the RIB's copy, resolve again every
    /// next hop it may change, and decide again the destinations of those
    /// whose resolution it changed, and only those. A route whose next
    /// hop no longer resolves is held ([`Held::NextHop`]) and no
    /// candidate; one whose next hop resolves again is a candidate again,
    /// with no UPDATE and no policy run. A best route whose next hop
    /// resolves through another hop stays the best, and goes to the FIB
    /// again through the new one; no neighbor sees the hop, so nothing is
    /// sent for it. What follows comes out after one
    /// [`Output::NextHops`] that counts it, when a next hop changed: FIB
    /// changes, and UPDATEs sent or held back by the RFC 4271 §9.2.1.1
    /// pacing, as for an UPDATE. A withdrawal goes at once; the route
    /// coming back is a change within the advertisement interval like any
    /// other.
    ///
    /// The first table given ends the default of every next hop resolving
    /// to itself. Give it before any route comes, so that no route is
    /// judged against no table: it then moves nothing.
    pub fn kernel(&mut self, update: KernelUpdate, now: Instant, out: &mut impl Sink) {
        let freed: Vec<Prefix> = match &update {
            KernelUpdate::Changes(changes) => changes
                .iter()
                .filter_map(|c| match c {
                    KernelChange::Gone { prefix, .. } => Some(*prefix),
                    _ => None,
                })
                .collect(),
            KernelUpdate::Table { .. } => Vec::new(),
        };
        let followed = Rib::followed(&update);
        // What is no route may be about any neighbor.
        let is_route =
            |c: &KernelChange| matches!(c, KernelChange::Route(_) | KernelChange::Gone { .. });
        let routes = match &update {
            KernelUpdate::Changes(all) if all.iter().all(is_route) => followed.clone(),
            _ => None,
        };
        let shifts = self.s.nexthops.update(KernelTable::Own, update);
        self.next_hops_moved(&shifts, now, out);
        self.leave_dark_networks(now, out);
        self.follow_kernel(followed, now, out);
        self.offer_again(&freed, out);
        self.follow_link_locals(routes.as_deref(), now, out);
    }

    /// Send again what went out with another link-local address, or without
    /// one, than ours is now on the network shared with a peer, where nothing but routes to
    /// `routes` has changed, or anything if that is `None`.
    ///
    /// Time: O(p), p the peers, and more for those that a route covers.
    fn follow_link_locals(&mut self, routes: Option<&[Prefix]>, now: Instant, out: &mut impl Sink) {
        let routes = routes.map(nexthop::Covering::new);
        let changed: Vec<IpAddr> = (self.peers())
            .filter(|p| routes.as_ref().is_none_or(|r| r.covers(p.addr)))
            .filter(|p| {
                p.our_addr(AddressFamily::IPV6_UNICAST).is_ipv6()
                    && self.s.link_local(p) != p.options.link_local
                    || self.s.nexthops.other_addr(p) != p.options.other_addr
                    || self.s.link(p) != (p.options.link, p.options.scope)
            })
            .map(|p| p.addr)
            .collect();
        for addr in changed {
            let Some(id) = self.s.up_id(addr) else {
                continue;
            };
            let link_local = self.s.link_local(&self.s.peer(id).info);
            let link = self.s.link(&self.s.peer(id).info);
            let other = self.s.nexthops.other_addr(&self.s.peer(id).info);
            self.s.regroup();
            let info = &mut self.s.peer_mut(id).info;
            info.options.link_local = link_local;
            info.options.other_addr = other;
            (info.options.link, info.options.scope) = link;
            for family in info.families.clone() {
                self.refresh(addr, family, now, out);
            }
        }
    }

    /// Take the interior cost to a next hop from `source` (RFC 4271 §9.1.2.2
    /// e)), and decide again between the routes it tells apart.
    pub fn set_igp_cost(&mut self, source: IgpCost, now: Instant, out: &mut impl Sink) {
        let shifts = self.s.nexthops.set_igp_cost(source);
        self.next_hops_moved(&shifts, now, out);
    }

    /// [`Rib::set_igp_cost`] and [`Rib::set_through_default`].
    pub fn set_resolving(
        &mut self,
        cost: IgpCost,
        through_default: bool,
        now: Instant,
        out: &mut impl Sink,
    ) {
        self.set_igp_cost(cost, now, out);
        self.set_through_default(through_default, now, out);
    }

    /// Whether a next hop may resolve through a default route. RFC 4271 §9.1.2.1 has it
    /// unresolvable where "the BGP speaker's Routing Table contains no route matching" it.
    ///
    /// NOTE(interop): one does in BIRD, and in FRR with `resolve-via-default`.
    pub fn set_through_default(&mut self, on: bool, now: Instant, out: &mut impl Sink) {
        let shifts = self.s.nexthops.set_through_default(on);
        self.next_hops_moved(&shifts, now, out);
    }

    /// Decide again the destinations of the next hops that `shifts` names.
    ///
    /// RFC 4271 §9.1.2: "If either the immediate next-hop or the IGP cost to
    /// the `NEXT_HOP` (where the `NEXT_HOP` is resolved through an IGP route)
    /// changes, Phase 2 Route Selection MUST be performed again."
    pub(crate) fn next_hops_moved(
        &mut self,
        shifts: &[(Target, Shift)],
        now: Instant,
        out: &mut impl Sink,
    ) {
        if shifts.is_empty() {
            self.settle_next_hops(now, out);
            return;
        }
        let (v4, v6) = self.through(shifts);
        let mut scratch = self.scratch.take().unwrap_or_default();
        let tally = self.walk_points(&v4, &v6, validation::Rejudge::NextHop(shifts), &mut scratch);
        // One that goes another way by the same hop is of no interest by itself.
        let of_interest =
            |(_, s): &&(Target, Shift)| *s != Shift::Rerouted || tally.held + tally.released > 0;
        let shifts: Vec<_> = shifts.iter().filter(of_interest).copied().collect();
        if shifts.is_empty() {
            self.finish(&mut scratch, now, out);
            self.scratch = Some(scratch);
            return;
        }
        let count = |s: Shift| shifts.iter().filter(|(_, x)| *x == s).count();
        out.put(Output::NextHops(NextHopsChanged {
            resolved: count(Shift::Resolved),
            unresolved: count(Shift::Unresolved),
            moved: count(Shift::Moved) + count(Shift::Rerouted),
            recosted: count(Shift::Recosted),
            next_hops: shifts
                .iter()
                .map(|(a, _)| self.s.nexthops.report(*a))
                .collect(),
            shifts: shifts.iter().map(|(_, s)| *s).collect(),
            held: tally.held,
            released: tally.released,
            best_changed: validation::best_changed(&scratch.dirty),
        }));
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }

    /// Offer the FIB again the best route to each of `freed`, destinations
    /// a route of the kernel's table left: the FIB installs a route only
    /// where no route of another program has its destination and metric,
    /// and leaves it out while one has (`bgpfc_fib`, `FibError::Occupied`),
    /// so such a route may be waiting for that place. The change names the
    /// hop as both new and previous: one the FIB has installed already
    /// asks for nothing, nor does dry-run, which reports changes of the
    /// RIB's routes alone.
    fn offer_again(&mut self, freed: &[Prefix], out: &mut impl Sink) {
        for &prefix in freed {
            let family = prefix.family();
            // RFC 4724 §4.1: nothing for the FIB while route selection is
            // deferred; its end offers every route.
            if self.s.deferred(family) {
                continue;
            }
            let Some(best) = self
                .tables
                .get(family)
                .and_then(|t| t.get(prefix))
                .and_then(|d| self.s.best(d))
            else {
                continue;
            };
            if let Some(hops) = self.s.given(prefix, &best) {
                out.put(Output::Fib(FibChange {
                    family,
                    prefix,
                    next_hop: Some(hops.clone()),
                    previous: Some(hops),
                }));
            }
        }
    }

    /// Where the kernel's route to `prefix` itself sends what it matches: that of a route of
    /// our own which stands for it.
    ///
    /// Time: O(log n), n the kernel's routes.
    #[must_use]
    pub fn kernel_way(&self, prefix: Prefix) -> Option<nexthop::Via> {
        let on = self.s.nexthops.networks_of(prefix).next();
        let on = on.map(|(n, _)| nexthop::Via::Unicast {
            gateway: None,
            oif: n.index,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        });
        self.s.nexthops.kernel_route(prefix).map(|r| r.via).or(on)
    }

    /// Whether the kernel is given the best route to `prefix`.
    ///
    /// Time: O(1), and what policy takes.
    #[must_use]
    pub fn goes_to_kernel(&self, family: AddressFamily, prefix: Prefix) -> bool {
        let best = (self.tables.get(family)).and_then(|t| self.s.best(t.get(prefix)?));
        best.is_some_and(|b| self.s.given(prefix, &b).is_some())
    }

    /// Where packets with each of our labels go that there is a route to, for the kernel
    /// ([`Output::Label`]).
    pub fn label_routes(&self) -> impl Iterator<Item = (Label, Hop)> {
        let table = self.tables.get(AddressFamily::LABELS).into_iter();
        table.flat_map(|t| t.after(None)).filter_map(|(p, dest)| {
            let hop = self.s.given(p, &self.s.best(dest)?)?.first();
            Some((self.s.cx.names.label(p)?, hop)).filter(|(_, h)| !h.is_discard())
        })
    }

    /// Whether routes get labels by [`Rib::set_labelers`], or there are any to labels.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn gives_labels(&self) -> bool {
        !self.s.nexthops.fecs.is_empty() || self.tables.get(AddressFamily::LABELS).is_some()
    }

    /// Every next hop the routes in the Adj-RIBs-In use, in address order:
    /// what it resolves to, through which interface, and how many routes
    /// use it.
    #[must_use]
    pub fn next_hops(&self) -> Vec<NextHopReport> {
        self.s.nexthops.reports()
    }

    /// Routes in the RIB's copy of the kernel's routing table; `None` until
    /// [`Rib::kernel`] gives one.
    #[must_use]
    pub fn kernel_routes(&self) -> Option<usize> {
        self.s.nexthops.kernel_routes()
    }

    /// Check that what the FIB was given for each destination is what its
    /// routes make it, worked out anew.
    #[cfg(test)]
    pub(crate) fn check_multipath(&self) {
        for (_, table) in self.tables.iter() {
            for (prefix, dest) in table.iter() {
                let best = self.s.best(dest);
                let given = best.and_then(|b| self.s.given(prefix, &b));
                assert_eq!(given, self.s.hops(prefix, dest), "{prefix}");
            }
        }
    }

    /// Check what is counted of the routes of each peer against a scan of the
    /// tables: how many there are, how many are held and how many stale.
    #[cfg(test)]
    pub(crate) fn check_counts(&self) {
        let mut want: HashMap<(IpAddr, AddressFamily), [usize; 4]> = HashMap::new();
        for (family, table) in self.tables.iter() {
            for (r, _) in table.iter().flat_map(|(_, d)| d.iter()) {
                let of = self.s.peer(r.peer()).info.addr;
                let n = want.entry((of, family)).or_default();
                n[0] += 1;
                n[1] += usize::from(r.is_held());
                n[2] += usize::from(r.held() == Some(Held::Policy));
                n[3] += usize::from(r.is_stale());
            }
        }
        let mut have: HashMap<(IpAddr, AddressFamily), [usize; 4]> = HashMap::new();
        for p in self.s.peers.iter().flatten() {
            let of_peer = [
                &p.adj_in_count,
                &p.adj_in_held,
                &p.adj_in_refused,
                &p.adj_in_stale,
            ];
            for (i, counts) in of_peer.into_iter().enumerate() {
                for (family, n) in counts.iter().filter(|(_, n)| **n > 0) {
                    have.entry((p.info.addr, family)).or_default()[i] += n;
                }
            }
        }
        assert_eq!(have, want);
    }

    /// Check the next-hop index against a scan of the tables: every next
    /// hop a route uses is tracked with exactly its routes and
    /// destinations, nothing else is, each resolves as the kernel's copy
    /// says, every candidate's next hop resolves and no route is held for
    /// a next hop that does.
    #[cfg(test)]
    pub(crate) fn check_next_hops(&self) {
        let mut want: HashMap<Target, nexthop::Uses> = HashMap::new();
        let peers = self.s.peers.iter().flatten();
        let held = peers.flat_map(|p| p.pacing.values().flat_map(Pacing::all_held));
        self.s.pool().check_with(
            (self.tables.iter())
                .flat_map(|(_, t)| t.iter())
                .flat_map(|(_, d)| d.iter().map(|(r, _)| r)),
            held.filter_map(|(_, h)| h.set()),
        );
        self.check_counts();
        for (_, table) in self.tables.iter() {
            for (prefix, dest) in table.iter() {
                for (r, _) in dest.iter() {
                    self.s.nexthops.check_hop(r);
                    let from = &self.s.peer(r.peer()).neighbor;
                    let own = from.is_neighbor_as(self.s.pool().attrs(r));
                    assert_eq!(own, r.has_own_as(), "{prefix}");
                    let key = self.s.pool().next_hop(r);
                    let uses = want.entry(key).or_default();
                    uses.0 += 1;
                    match Ipv4Key::new(prefix) {
                        Some(k) => uses.1.insert(k),
                        None => uses.2.insert(prefix),
                    };
                    if key.addr == nexthop::KERNELS {
                        assert_eq!(r.held(), None, "{prefix}");
                        continue;
                    }
                    let info = &self.s.peer(r.peer()).info;
                    let hop = self.s.nexthops.resolution(key).hop();
                    let hides = !info.options.on_link_next_hops
                        && nexthop::would_hide(prefix, key, &self.s.nexthops.resolution(key));
                    let resolved = hop.is_some() && !hides;
                    let on_link = !info.options.on_link_next_hops
                        || self.s.nexthops.is_near(key)
                        || key.addr == info.addr;
                    match r.held() {
                        None => {
                            assert!(resolved && on_link, "{prefix}: candidate through {key}");
                        }
                        Some(Held::OffLink) => {
                            assert!(resolved && !on_link, "{prefix}: held for {key}");
                        }
                        Some(Held::NextHop) => assert!(!resolved, "{prefix}: held for {key}"),
                        Some(_) => {}
                    }
                }
            }
        }
        self.s.nexthops.check(&want);
    }

    /// The Adj-RIB-Out for `addr` and `family`, in prefix order: each
    /// route as the export policy leaves it, before the session rewrite
    /// (RFC 4271 §5.1) that encoding applies, or for a destination pacing
    /// holds back, what the peer was last sent. Worked out from the
    /// Loc-RIB, which is how the RIB keeps it.
    #[must_use]
    pub fn adj_rib_out(
        &self,
        addr: IpAddr,
        family: AddressFamily,
    ) -> std::vec::IntoIter<(Prefix, Arc<AttrSet>)> {
        let Some(id) = self.s.up_id(addr) else {
            return Vec::new().into_iter();
        };
        if self.s.peer(id).info.path_limit(family).is_some() {
            // RFC 7911 §5: every path it has been sent, a prefix more than
            // once if it has several.
            let paths = self.sent_paths(addr, family);
            return paths
                .into_iter()
                .map(|(prefix, _, attrs)| (prefix, attrs))
                .collect::<Vec<_>>()
                .into_iter();
        }
        let pacing = self.s.peer(id).pacing.get(family);
        let mut out = Vec::new();
        if let Some(table) = self.tables.get(family) {
            for (prefix, dest) in table.iter() {
                if pacing.and_then(|p| p.held(prefix)).is_some() {
                    continue;
                }
                match self.s.told(id, family, prefix, self.s.best(dest).as_ref()) {
                    Some(Exported::Own(a) | Exported::Changed(a)) => out.push((prefix, a)),
                    None => {}
                }
            }
        }
        if let Some(pacing) = pacing {
            for (prefix, h) in pacing.all_held() {
                if let Some(n) = h.set() {
                    out.push((prefix, Arc::clone(self.s.pool().held(n))));
                }
            }
            out.sort_by_key(|(p, _)| *p);
        }
        out.into_iter()
    }

    /// The paths peer `addr` has been sent of `family`, in prefix order,
    /// each with the Path Identifier it was sent with (RFC 7911 §5) and
    /// the attributes as the export policy left them, before the session
    /// rewrite (RFC 4271 §5.1). Empty unless the peer is sent several
    /// paths of the family: what any other peer has is [`Rib::adj_rib_out`].
    #[must_use]
    pub fn sent_paths(
        &self,
        addr: IpAddr,
        family: AddressFamily,
    ) -> Vec<(Prefix, PathId, Arc<AttrSet>)> {
        let Some(id) = self.s.up_id(addr) else {
            return Vec::new();
        };
        let Some(sent) = self.s.peer(id).sent.get(family) else {
            return Vec::new();
        };
        let mut out: Vec<_> = sent
            .iter()
            .flat_map(|(prefix, paths)| {
                paths
                    .iter()
                    .map(move |p| (prefix, PathId(p.tx), Arc::clone(&p.attrs)))
            })
            .collect();
        out.sort_by_key(|(prefix, id, _)| (*prefix, *id));
        out
    }

    /// The best routes of `family` after `from` that export policy keeps
    /// from `addr`, each with its state as it would leave. RFC 8893 §4: "An
    /// implementation SHOULD be able to list announcements that were not sent
    /// to a peer, e.g., because they were marked Invalid".
    pub fn refused_after(
        &self,
        addr: IpAddr,
        family: AddressFamily,
        from: Option<Prefix>,
    ) -> impl Iterator<Item = (Prefix, RouteRef<'_>, RovState)> {
        let all = self.offered_after(addr, family, from);
        all.filter(|o| o.accepted.is_none())
            .map(|o| (o.prefix, o.route, o.leaves))
    }

    /// The best routes of `family` after `from` that may go to `addr` but for export policy,
    /// with what that says of them.
    ///
    /// Time: O(1) for each destination passed by.
    pub fn offered_after(
        &self,
        addr: IpAddr,
        family: AddressFamily,
        from: Option<Prefix>,
    ) -> impl Iterator<Item = Offered<'_>> {
        let table = (self.s.up_id(addr)).and_then(|id| Some((id, self.tables.get(family)?)));
        table.into_iter().flat_map(move |(id, table)| {
            let to = &self.s.peer(id).info;
            table.after(from).filter_map(move |(prefix, dest)| {
                let packed = dest.best()?;
                let source = Source::of(&self.s.peer(packed.peer()).info);
                if !export::eligible(family, source, to) {
                    return None;
                }
                let by = self.s.exporting_to(id, family, prefix);
                let best = self.s.pool().open(packed);
                let egress = Egress {
                    is_sent: false,
                    ..self.s.egress(by, prefix, &best, to)
                };
                let attrs = &best.attrs;
                // RFC 9234 §5: nor is there anything for policy to say of these.
                let marked = export::has_roles(attrs) && otc::blocks_egress(attrs, to);
                let from = &self.s.peer(best.peer).info;
                let stale = peer::is_long_lived_stale(from.addr, attrs) && !to.takes_stale();
                let been = reflection::reflected(source, to) && !reflection::is_for(attrs, to);
                if marked || stale || been || by.stays(source, attrs, to) {
                    return None;
                }
                let names = self.s.cx.names.subject(prefix);
                self.s.say_way(by.policies, prefix, attrs);
                let verdict = (by.policies).export_validated(to, family, names, attrs, &egress);
                let accepted = match verdict {
                    Verdict::Accept => Some(Arc::clone(attrs)),
                    Verdict::Modified(a) => Some(a.pack()),
                    Verdict::Reject => None,
                };
                // No policy can have those go there that may not.
                let goes =
                    |a: &Arc<AttrSet>| by.policies.as_in_bird() || export::permitted(family, a, to);
                if !accepted.as_ref().is_none_or(goes) {
                    return None;
                }
                Some(Offered {
                    prefix,
                    route: self.s.route_ref(family, packed, dest.id(0)),
                    leaves: egress.state(attrs.as_path()),
                    accepted,
                })
            })
        })
    }

    /// The longest prefix that covers `prefix` and has a route in use.
    ///
    /// Time: O(1), a lookup for each length there may be.
    #[must_use]
    pub fn longest_match(&self, family: AddressFamily, prefix: Prefix) -> Option<Prefix> {
        let table = self.tables.get(family)?;
        (0..=prefix.prefix_len())
            .rev()
            .filter_map(|len| Prefix::new(prefix.addr(), len))
            .find(|p| table.get(*p).is_some_and(|d| d.best().is_some()))
    }

    /// How many routes of `family` are candidates, how many are held, and how many
    /// destinations have a chosen one.
    ///
    /// Time: O(the peers).
    #[must_use]
    pub fn totals(&self, family: AddressFamily) -> Totals {
        let mut all = Totals::default();
        for p in self.s.peers.iter().flatten() {
            let held = p.held(family);
            all.held += held;
            all.candidates += p.received(family).saturating_sub(held);
            all.chosen += p.chosen.get(family).copied().unwrap_or(0);
        }
        all
    }

    /// Whether an incorrect multiprotocol attribute disabled `family` for
    /// the session of `addr` (RFC 4760 §7): what it sends of it is ignored.
    #[must_use]
    pub fn family_disabled(&self, addr: IpAddr, family: AddressFamily) -> bool {
        self.s
            .up_id(addr)
            .is_some_and(|id| self.s.peer(id).disabled.contains(&family))
    }

    /// When the second and the third best routes are looked for next, which is among what
    /// [`Rib::next_deadline`] is the first of. For tests.
    #[doc(hidden)]
    #[must_use]
    pub fn next_ranking(&self) -> Option<Instant> {
        self.s.backups.next_deadline()
    }

    /// How many destinations have a second or a third best route that is not known yet, or one
    /// of another peer where there are Path Identifiers. O(n), for tests.
    #[doc(hidden)]
    #[must_use]
    pub fn unranked(&self) -> usize {
        (self.tables.iter())
            .map(|(_, t)| t.unordered().filter(|(_, d)| d.lacks_order()).count())
            .sum()
    }

    /// The first destination whose routes are not in the order it says: the
    /// best first, and the second and the third best next where they are known, and those of other
    /// peers where they are.
    /// O(routes), for tests.
    #[doc(hidden)]
    #[must_use]
    pub fn misplaced(&self) -> Option<Prefix> {
        let (decide, hops) = (self.s.decide(), &self.s.nexthops);
        let right = |d: Dest<'_>| {
            let n = d.candidates();
            let first = d
                .iter()
                .next()
                .is_none_or(|(r, _)| r.peer() == d.first_peer());
            let next = [(Ranked::Second, 1), (Ranked::Third, 2)];
            let next = (next.into_iter().filter(|(known, _)| d.ranked() >= *known))
                .all(|(_, i)| decide.pick(hops, d, i, n).is_none_or(|best| best == i));
            let without = |peers| decide.pick_without(hops, d, peers);
            let others = d.others();
            let peer = |o| match o {
                Other::At(i) => d.route(i).peer(),
                _ => d.first_peer(),
            };
            let others = !d.has_paths()
                || (others[0] == Other::Unknown || others[0] == without([d.first_peer(); 2]))
                    && (others[1] == Other::Unknown
                        || others[1] == without([d.first_peer(), peer(others[0])]));
            first && next && others && matches!(decide.pick(hops, d, 0, n), None | Some(0))
        };
        (self.tables.iter())
            .find_map(|(_, t)| t.after(None).find(|(_, d)| !right(*d)))
            .map(|(p, _)| p)
    }

    /// How many routes the Adj-RIBs-In hold, stale ones included.
    #[must_use]
    pub fn routes_held(&self) -> usize {
        (self.s.peers.iter().flatten())
            .flat_map(|p| p.adj_in_count.values())
            .sum()
    }

    /// Route counts for `addr`.
    #[must_use]
    pub fn peer_stats(&self, addr: IpAddr) -> Option<PeerStats> {
        let p = self.s.peer(self.s.up_id(addr)?);
        let mut stats = PeerStats::default();
        let mut taken: Vec<AddressFamily> = p
            .info
            .receive_families
            .iter()
            .chain(&p.info.families)
            .copied()
            .collect();
        taken.sort();
        taken.dedup();
        for family in taken {
            stats.received.push((family, p.received(family)));
            stats.held.push((family, p.held(family)));
            let chosen = p.chosen.get(family).copied().unwrap_or(0);
            stats.chosen.push((family, chosen));
        }
        for family in &p.info.families {
            let offered = p.advertised.get(*family).copied().unwrap_or(0);
            let n = p.limits.sent(&p.info, *family).unwrap_or(offered);
            stats.advertised.push((*family, n));
        }
        for (family, wanted) in p.wanted.iter() {
            stats.filters.push((family, wanted.entries()));
        }
        stats.input = p.input;
        stats.over = p.limits.over();
        Some(stats)
    }

    /// Peers currently up.
    pub fn peers(&self) -> impl Iterator<Item = &PeerInfo> {
        self.s
            .peers
            .iter()
            .flatten()
            .filter(|p| !p.leaving && LocalSource::of(p.info.addr).is_none())
            .map(|p| &p.info)
    }

    /// The peers with routes in the Adj-RIBs-In: those up, those whose
    /// routes are kept as stale (RFC 4724 §4.2), and what stands for one for
    /// the routes of our own ([`LocalSource`]).
    pub fn sources(&self) -> impl Iterator<Item = &PeerInfo> {
        self.s
            .peers
            .iter()
            .flatten()
            .filter(|p| !p.leaving || p.stale.is_some())
            .map(|p| &p.info)
    }

    /// Distinct attribute sets held.
    #[must_use]
    pub fn attribute_sets(&self) -> usize {
        self.s.nexthops.pool.len()
    }
}

impl Sessions {
    /// The slot of `addr`, whether its session is up or only its routes
    /// are kept (RFC 4724 §4.2).
    fn id(&self, addr: IpAddr) -> Option<PeerId> {
        self.by_addr.get(&addr).copied()
    }

    /// The slot of `addr` if its session is up: the one inputs about a
    /// session are for.
    fn up_id(&self, addr: IpAddr) -> Option<PeerId> {
        let id = self.id(addr)?;
        (!self.peer(id).leaving).then_some(id)
    }

    /// The peers that are up.
    fn up_ids(&self) -> Vec<PeerId> {
        let up = self.by_addr.values().copied();
        let mut all: Vec<PeerId> = up.filter(|id| !self.peer(*id).leaving).collect();
        all.sort_unstable();
        all
    }

    fn peer(&self, id: PeerId) -> &PeerState {
        // invariant: ids are only handed out for occupied slots, and a
        // slot is freed only after every route naming it is gone.
        self.peers[id.index()].as_ref().unwrap()
    }

    fn peer_mut(&mut self, id: PeerId) -> &mut PeerState {
        // invariant: as in `peer`.
        self.peers[id.index()].as_mut().unwrap()
    }

    /// Take `now` as the time of the input being handled, in pacing
    /// time; the first instant ever given is tick 0.
    fn tick(&mut self, now: Instant) -> Now {
        self.at = self.clock.get_or_insert(Clock::new(now)).now(now);
        self.at
    }

    /// Put `state` in the slot its address has, or in a free one.
    fn add(&mut self, state: PeerState) {
        let id = if let Some(id) = self.by_addr.get(&state.info.addr) {
            *id
        } else {
            let i = if let Some(i) = self.peers.iter().position(Option::is_none) {
                i
            } else {
                self.peers.push(None);
                self.peers.len() - 1
            };
            let id = PeerId::at(i);
            self.by_addr.insert(state.info.addr, id);
            id
        };
        self.path_senders += usize::from(state.info.by_destination());
        self.damps |= state.damper.is_some();
        self.peers[id.index()] = Some(state);
        self.regroup();
    }

    /// Forget `addr`, whose routes are gone; its slot is free, and its
    /// wake-ups have nothing left to wake.
    fn remove(&mut self, addr: IpAddr) {
        let Some(id) = self.by_addr.remove(&addr) else {
            return;
        };
        if let Some(mut state) = self.peers[id.index()].take() {
            self.release_session(&mut state, id);
        }
        self.damps = self.peers.iter().flatten().any(|p| p.damper.is_some());
        self.regroup();
        self.cancel_peer_timers(id);
    }

    /// Give back what a session of peer `id` holds, so that the peer has
    /// none of it: the attribute sets of the paths it was sent and of the
    /// destinations pacing holds for it, and the wake-ups for them.
    fn release_session(&mut self, state: &mut PeerState, id: PeerId) {
        // Taken, like the rest: a peer whose routes were kept as stale comes
        // here once more when those go (RFC 4724 §4.2).
        self.path_senders -= usize::from(state.info.by_destination());
        state.info.add_path_send = Vec::new();
        state.info.options.route_server = RouteServer::No;
        for instead in std::mem::take(&mut state.instead).into_values() {
            for (_, a) in instead.into_entries() {
                self.nexthops.pool.release(a);
            }
        }
        // The attribute sets of the paths it was sent.
        for sent in std::mem::take(&mut state.sent).into_values() {
            for (_, paths) in sent.into_entries() {
                for p in paths.into_vec() {
                    self.nexthops.pool.release(p.attrs);
                }
            }
        }
        for pacing in std::mem::take(&mut state.pacing).into_values() {
            for h in pacing.into_held() {
                if let Some(has) = h.into_set() {
                    self.nexthops.pool.drop_held(has);
                }
            }
        }
        state.advertised = FamilyMap::default();
        self.deadlines.retain(|Reverse(d)| d.peer != id);
        shrink_heap(&mut self.deadlines);
        self.sweeps.retain(|Reverse((_, peer, _))| *peer != id);
        shrink_heap(&mut self.sweeps);
    }

    /// Sweep the pacing whose sweeps are due by `now`.
    fn sweep(&mut self, now: Now) {
        while let Some(&Reverse((at, id, family))) = self.sweeps.peek()
            && at <= now.floor
        {
            self.sweeps.pop();
            let next = self.peers[id.index()]
                .as_mut()
                .and_then(|p| p.pacing.get_mut(family))
                .and_then(|p| p.swept(at, now));
            if let Some(next) = next {
                self.sweeps.push(Reverse((next, id, family)));
            }
        }
        shrink_heap(&mut self.sweeps);
    }

    /// Queue a sweep of `id`'s pacing for `family`, if it remembers
    /// something and has none queued.
    fn queue_sweep(&mut self, id: PeerId, family: AddressFamily) {
        let at = self
            .peer_mut(id)
            .pacing
            .get_mut(family)
            .and_then(Pacing::queue_sweep);
        if let Some(at) = at {
            self.sweeps.push(Reverse((at, id, family)));
        }
    }

    /// Whether anybody follows more of a destination than its best route: a peer that is
    /// sent several paths or chooses for itself, or the FIB, if traffic is shared.
    ///
    /// Time: O(1).
    fn follows_more(&self) -> bool {
        self.path_senders > 0 || self.may_share()
    }

    /// What Phase 2 needs of the sessions.
    fn decide(&self) -> Decide<'_> {
        Decide {
            peers: &self.peers,
            ranking: self.cx.acting.ranking,
            thirds: self.backups.are_kept(),
            best_alone: !self.follows_more(),
        }
    }

    /// What Phase 2 needs, and the next-hop index, which removing routes
    /// keeps up to date.
    fn split(&mut self) -> (Decide<'_>, &mut NextHops) {
        let (_, decide, nexthops) = self.split_context();
        (decide, nexthops)
    }

    /// As [`split`](Self::split), with what import works with.
    fn split_context(&mut self) -> (&mut Context, Decide<'_>, &mut NextHops) {
        let best_alone = !self.follows_more();
        let ranking = self.cx.acting.ranking;
        (
            &mut self.cx,
            Decide {
                peers: &self.peers,
                ranking,
                thirds: self.backups.are_kept(),
                best_alone,
            },
            &mut self.nexthops,
        )
    }

    /// The attributes of the routes in the tables.
    fn pool(&self) -> &AttrPool {
        &self.nexthops.pool
    }

    /// The best route of `dest`, for the FIB and the peers ([`AttrPool::used`]).
    ///
    /// Time: O(1).
    fn best(&self, dest: Dest<'_>) -> Option<Route> {
        dest.best().map(|r| self.pool().used(r))
    }

    /// A route of `family` as the control plane sees it, which has the Path
    /// Identifier `id` it came with if its peer sends them (RFC 7911 §3).
    fn route_ref<'a>(&'a self, family: AddressFamily, r: &'a Packed, id: u32) -> RouteRef<'a> {
        let peer = self.peer(r.peer());
        let verdicts = r.verdicts();
        RouteRef {
            peer: peer.neighbor.addr,
            attrs: self.pool().attrs(r),
            received: Received(self.pool(), r),
            rov: verdicts.rov(),
            rov_set: verdicts.rov_set(),
            aspa: verdicts.aspa(),
            held: r.held(),
            path_id: peer.info.receives_paths(family).then_some(PathId(id)),
            stale: r.is_stale(),
            shared: false,
        }
    }

    /// Look at what removing the routes of `id` from `some` destinations will, or
    /// from those `only_best` that it is the best for. Each of them is somewhere else
    /// in memory, and the processor waits for many at once when nothing else is in
    /// between: one after the other, with the work on each, takes three times as
    /// long.
    ///
    /// Time: O(n k), n the destinations and k their routes.
    fn glance(&self, id: PeerId, some: store::Group<'_>, only_best: bool) {
        let some = || some.iter().filter(|d| !only_best || d.first_peer() == id);
        let mut seen = some().fold(0, |n: u32, d| n.wrapping_add(d.glance()));
        let pool = self.pool();
        for d in some() {
            if let Some(i) = d.position_of_peer(id) {
                seen = seen.wrapping_add(pool.glance(d.route(i)));
            }
            // The one that takes its place.
            if only_best && let Some((next, _)) = d.candidate(1) {
                seen = seen.wrapping_add(pool.glance(next));
            }
        }
        if only_best {
            for r in some().flat_map(|d| d.iter().take(2)) {
                seen = seen.wrapping_add(AttrSet::glance(pool.attrs(r.0)));
            }
        }
        std::hint::black_box(seen);
    }

    /// The peer `id` is gone: [`Sessions::remove_route`], and what follows from it, some
    /// destinations at a time. Whether the destination has routes yet.
    ///
    /// Time: O(k), k its routes.
    fn leave(
        &mut self,
        id: PeerId,
        (family, prefix): (AddressFamily, Prefix),
        dest: &mut DestMut<'_>,
        leaving: &mut Leaving,
        out: &mut impl Sink,
    ) -> bool {
        if leaving.untold.len() >= UNTOLD {
            self.tell_all(leaving, out);
        }
        self.remove_route((family, prefix), dest, id, leaving, out)
    }

    /// [`Sessions::leave`], once more or for the first time, with the destination made ready for
    /// the next peer that goes. The one after that can wait ([`backup`]).
    ///
    /// Time: O(k log k), k its routes.
    fn leave_ranked(
        &mut self,
        id: PeerId,
        (family, prefix): (AddressFamily, Prefix),
        dest: &mut DestMut<'_>,
        leaving: &mut Leaving,
        out: &mut impl Sink,
    ) -> bool {
        let kept = self.leave(id, (family, prefix), dest, leaving, out);
        if kept && dest.has_paths() {
            self.decide().rank_others(&self.nexthops, dest, false);
        } else if kept {
            self.decide().rank(&self.nexthops, dest);
        }
        leaving.lacks_order |= dest.view().lacks_order();
        kept
    }

    /// Remove `id`'s routes from `dest`, if it has any, and settle the
    /// destination. Whether it still has routes. A peer sent with ADD-PATH
    /// has a route for each path (RFC 7911 §5).
    fn remove_route(
        &mut self,
        (family, prefix): (AddressFamily, Prefix),
        dest: &mut DestMut<'_>,
        id: PeerId,
        leaving: &mut Leaving,
        out: &mut impl Sink,
    ) -> bool {
        let Some(i) = dest.position_of_peer(id) else {
            return true;
        };
        // A route that was not the best goes, and the best stays: nothing for
        // the FIB or for the peers, but those that are sent several.
        if i > 0 && self.path_senders == 0 && !self.multipath.enabled() {
            let meds = self.decide().meds_matter(&self.nexthops, dest.view());
            if !self
                .decide()
                .depends_on(&self.nexthops, dest.view(), i, meds)
            {
                if let Some(gone) = self.nexthops.forget(prefix, dest, i, meds) {
                    self.release_route(gone);
                }
                return true;
            }
        }
        let old = self.best(dest.view());
        // The next one is the best then, and has been chosen already.
        let chosen = i == 0 && dest.ranked() > Ranked::First;
        // Of a peer with several paths all go, and the next one may be of them.
        let turn = (i == 0).then(|| dest.view().turn()).flatten();
        let removed = self.nexthops.take(prefix, dest, i);
        // More only for a peer sent with ADD-PATH, so nothing is allocated
        // for any other.
        let mut more: Vec<Route> = Vec::new();
        while let Some(next) = dest.position_of_peer(id) {
            more.push(self.nexthops.take(prefix, dest, next));
        }
        if let Some(turn) = turn {
            dest.take_turn(turn);
        } else if !chosen || !more.is_empty() {
            self.decide().run(&self.nexthops, dest);
        }
        let new = self.best(dest.view());
        self.note_chosen(family, old.as_ref(), new.as_ref());
        if self.path_senders > 0 {
            // They are told of the destination as a whole.
            let best = (old.as_ref(), new.as_ref());
            self.changed(
                family,
                prefix,
                best,
                Some(dest.view()),
                &mut leaving.batches,
                out,
            );
            drop(old);
        } else if self.deferred(family) {
            drop(old);
        } else {
            let best = (old.as_ref(), new.as_ref());
            self.forward(family, prefix, best, Some(dest.view()), out);
            (leaving.untold).push((family, prefix, old, new));
        }
        self.release_route(removed);
        for r in more {
            self.release_route(r);
        }
        !dest.is_empty()
    }

    /// Phase 3 for what a peer that is gone left `untold`.
    fn tell_all(&mut self, leaving: &mut Leaving, out: &mut impl Sink) {
        leaving.unsent += leaving.untold.len();
        for (family, prefix, old, new) in leaving.untold.drain(..) {
            let best = (old.as_ref(), new.as_ref());
            self.tell(family, prefix, best, None, &mut leaving.batches);
            for r in old.into_iter().chain(new) {
                self.release_route(r);
            }
        }
        if leaving.unsent >= UNSENT {
            leaving.unsent = 0;
            self.emit(&mut leaving.batches, out);
        }
    }

    /// Give the attribute sets of a route no longer held back to the
    /// interner.
    fn release_route(&mut self, route: Route) {
        self.nexthops.pool.release(route.attrs);
        if let Some(r) = route.received {
            self.nexthops.pool.release(r);
        }
    }

    /// The FIB and Phase 3 when the best route went from `old` to `new`
    /// ([`forward`](Self::forward), [`tell`](Self::tell)). O(1) for each peer.
    fn changed(
        &mut self,
        family: AddressFamily,
        prefix: Prefix,
        (old, new): (Option<&Route>, Option<&Route>),
        dest: Option<Dest<'_>>,
        batches: &mut Batches,
        out: &mut impl Sink,
    ) {
        // RFC 4724 §4.1: while route selection for the family is deferred
        // the speaker "has no routes to advertise to its peers and no
        // routes to update the forwarding state"; the end of the deferral
        // brings both up to date from the tables as they are then.
        if self.deferred(family) {
            return;
        }
        self.forward(family, prefix, (old, new), dest, out);
        self.tell(family, prefix, (old, new), dest, batches);
    }

    /// The best route to a destination of `family` went from `old` to `new`: count it for
    /// the peer it is from now, and no longer for that before.
    ///
    /// Time: O(1).
    fn note_chosen(&mut self, family: AddressFamily, old: Option<&Route>, new: Option<&Route>) {
        let (was, is) = (old.map(|r| r.peer), new.map(|r| r.peer));
        if was == is {
            return;
        }
        for (id, more) in [(was, -1), (is, 1)] {
            let state = id.and_then(|id| self.peers.get_mut(id.index())?.as_mut());
            if let Some(state) = state {
                let n = state.chosen.or_default(family);
                *n = n.saturating_add_signed(more);
            }
        }
    }

    /// The FIB change when the best route went from `old` to `new`: when
    /// another route is chosen, or the chosen one goes through another hop.
    fn forward(
        &mut self,
        family: AddressFamily,
        prefix: Prefix,
        (old, new): (Option<&Route>, Option<&Route>),
        dest: Option<Dest<'_>>,
        out: &mut impl Sink,
    ) {
        let route_changed = another(old, new);
        if family.is_unicast() {
            self.sids.chosen(prefix, new);
        }
        // RFC 4271 §9.3: the FIB follows the chosen route and the hop its
        // next hop resolves through; its validation state alone changes
        // nothing there. A best route's next hop resolves (`judge`), so
        // both are `Some` for a route. What the FIB was last given is the
        // hop before the input being handled changed it: in dry-run it
        // reports against that.
        let mut next_hop = None;
        let mut previous = None;
        if self.may_share() && family.is_unicast() {
            (previous, next_hop) = self.note_hops(prefix, dest);
        }
        // What a hop is takes many octets: it is worked out in its place, not handed on.
        if next_hop.is_none()
            && let Some(r) = new
        {
            next_hop = multipath::came_with(&r.attrs);
            if next_hop.is_none() {
                next_hop = self.nexthops.hop(r.next_hop()).map(Hops::One);
            }
        }
        if previous.is_none()
            && let Some(r) = old
        {
            previous = multipath::came_with(&r.attrs);
            if previous.is_none() {
                previous = self.nexthops.hop_before(r.next_hop()).map(Hops::One);
            }
        }
        if self.crossings.has(family) && (route_changed || next_hop != previous) {
            self.cross((family, prefix), new, out);
        }
        // The kernel has routes to IP prefixes and to labels.
        if !family.is_unicast() && family != AddressFamily::LABELS {
            self.note_change((family, prefix), (old, new));
            return;
        }
        if self.cx.policies.filters_kernel() {
            next_hop = new.and_then(|r| self.to_kernel((family, prefix), r, next_hop));
            previous = old.and_then(|r| self.to_kernel((family, prefix), r, previous));
        }
        // A route of our own that the kernel has is not installed.
        let hops = next_hop.is_some() || previous.is_some();
        let changed = route_changed || next_hop != previous;
        if changed && family.is_unicast() && self.cx.policies.igps() > 0 {
            self.tell_igps((family, prefix), new, out);
        }
        if let Some(label) = self.cx.names.label(prefix) {
            if next_hop != previous {
                let hop = next_hop.map(|h| h.first());
                let hop = hop.filter(|h| !h.is_discard());
                out.put(Output::Label { label, hop });
            }
        } else if hops && changed {
            out.put(Output::Fib(FibChange {
                family,
                prefix,
                next_hop,
                previous,
            }));
        }
        self.note_change((family, prefix), (old, new));
    }

    /// Note that the best route to `prefix` went from `old` to `new`, for those who follow that.
    ///
    /// Time: O(1).
    fn note_change(
        &mut self,
        (family, prefix): (AddressFamily, Prefix),
        (old, new): (Option<&Route>, Option<&Route>),
    ) {
        let route_changed = another(old, new);
        if route_changed && family.is_unicast() {
            self.cx.flows.note(prefix);
        } else if route_changed && self.cx.flows.knows(prefix) {
            self.cx.flows.chosen = true;
        }
        if route_changed && family.is_unicast() && self.summaries.cover(prefix) {
            let own = self.id(LocalSource::Aggregated.addr());
            let seen = |r: Option<&Route>| r.and_then(|r| Seen::of(r, own));
            self.moved.push((prefix, seen(old), seen(new)));
        }
        if route_changed && let Some(chosen) = &mut self.chosen {
            chosen.push((family, prefix));
        }
    }

    /// Say to `policies`, if they ask, where the route is going that they are given next, and
    /// what names its destination, if that is no IP prefix.
    ///
    /// Time: O(1), and as [`NextHops::way`] if they do.
    pub(crate) fn say_way(&self, policies: &dyn Policies, prefix: Prefix, attrs: &AttrSet) {
        if policies.asks_ways() {
            let (router, interface) = self.nexthops.way(prefix, attrs);
            policies.goes(router, interface);
        }
        if let Some((family, key)) = self.cx.names.key(prefix) {
            policies.names(family, key);
        }
    }

    /// What the kernel gets of `route`, which goes through `hops`.
    ///
    /// Time: O(1), and what policy takes if it has a say in it.
    pub(crate) fn to_kernel(
        &self,
        (family, prefix): (AddressFamily, Prefix),
        route: &Route,
        hops: Option<Hops>,
    ) -> Option<Hops> {
        let hops = hops?;
        if !self.cx.policies.filters_kernel() {
            return Some(hops);
        }
        let from = self.peer(route.peer).info.addr;
        let rov = route.effective_rov();
        self.say_way(&*self.cx.policies, prefix, &route.attrs);
        match (self.cx.policies).for_kernel(from, family, prefix, &route.attrs, rov) {
            ForKernel::AsItIs => Some(hops),
            ForKernel::Nothing => None,
            ForKernel::With { source, metric } => Some(hops.with(source, metric)),
        }
    }

    /// Phase 3 when the best route went from `old` to `new`: when another
    /// route is chosen, and also when the chosen one has another validation
    /// state, which export policy may look at; nothing when it is the same
    /// route as it was.
    fn tell(
        &mut self,
        family: AddressFamily,
        prefix: Prefix,
        (old, new): (Option<&Route>, Option<&Route>),
        dest: Option<Dest<'_>>,
        batches: &mut Batches,
    ) {
        let route_changed = another(old, new);
        let state_changed = match (old, new) {
            (Some(a), Some(b)) => !a.same_state(b),
            _ => route_changed,
        };
        // RFC 7311 §3.4.3: a change of the distance to the next hop is one of
        // the metric that is sent.
        let recosted = new.is_some_and(|r| {
            let addr = r.next_hop();
            r.attrs.aigp().is_some() && self.nexthops.cost(addr) != self.nexthops.cost_before(addr)
        });
        if route_changed || state_changed || recosted {
            self.disseminate(family, prefix, old, new, batches);
        }
        // RFC 7911 §5: a peer sent several paths hears of a change to any
        // of them, not only to the best.
        if self.path_senders > 0 {
            self.sync_senders(family, prefix, dest, batches);
            self.serve_clients(family, prefix, (old, new), dest, batches);
        }
    }

    /// Phase 3: every peer is told about the best route going from `old`
    /// to `new`, as far as export makes a difference to it, through its
    /// pacing (RFC 4271 §9.2.1.1), so every Loc-RIB change, whatever
    /// caused it, is rate-limited the same way.
    fn disseminate(
        &mut self,
        family: AddressFamily,
        prefix: Prefix,
        old: Option<&Route>,
        new: Option<&Route>,
        batches: &mut Batches,
    ) {
        let groups = self.tell_groups((family, prefix), (old, new), batches);
        let alone = groups.alone(family);
        for i in 0..alone.map_or(self.peers.len(), <[_]>::len) {
            let id = alone.map_or_else(|| PeerId::at(i), |ids| ids[i]);
            let Some(to) = &self.peers[id.index()] else {
                continue;
            };
            // A peer sent several paths is brought up to date with the
            // destination as a whole (`sync_senders`).
            // Nor is a client of a route server told of the best alone
            // (`serve_clients`).
            if to.leaving
                || !to.info.speaks(family)
                || to.info.path_limit(family).is_some()
                || to.info.options.chooses()
            {
                continue;
            }
            self.tell_one(id, (family, prefix), (old, new), batches);
        }
    }

    /// [`disseminate`](Self::disseminate) for peer `id`.
    fn tell_one(
        &mut self,
        id: PeerId,
        (family, prefix): (AddressFamily, Prefix),
        (old, new): (Option<&Route>, Option<&Route>),
        batches: &mut Batches,
    ) {
        // A peer is never sent its own routes (export::eligible): from
        // it before and after, there is nothing to do. With one peer
        // up, that is every route.
        let theirs = old.is_none_or(|r| r.peer == id) && new.is_none_or(|r| r.peer == id);
        if theirs && !members::echoes(family, &self.peer(id).info) {
            return;
        }
        let made = &mut batches.for_peer(id).made;
        let (before, after) = self.exported_both(made, (family, prefix), (old, new), id);
        let batch = batches.get(id, family);
        self.offer(id, (family, prefix), (before, after), None, batch);
    }

    /// What export makes of `old`, the best route before the input, and of `new` for `to`,
    /// `made` being what it made of such routes last.
    fn exported_both(
        &mut self,
        [past, now]: &mut LastMade,
        destination: (AddressFamily, Prefix),
        (old, new): (Option<&Route>, Option<&Route>),
        to: PeerId,
    ) -> (Option<Exported>, Option<Exported>) {
        let before = old.and_then(|r| self.exported_again(past, true, destination, r, to));
        let after = new.and_then(|r| self.exported_again(now, false, destination, r, to));
        (before, after)
    }

    /// [`exported`](Self::exported) where the route before may have had the same
    /// attributes, of which policy mostly makes the same then. By the policies of before
    /// the input if `past`.
    fn exported_again(
        &mut self,
        made: &mut Option<MadeFor>,
        past: bool,
        (family, prefix): (AddressFamily, Prefix),
        best: &Route,
        to: PeerId,
    ) -> Option<Exported> {
        let is_of = |m: &&MadeFor| {
            Arc::ptr_eq(&m.of, &best.attrs) && (m.from, m.family) == (best.peer, family)
        };
        let last = made.as_ref().filter(is_of);
        let mut did = last.map(|m| m.did);
        let by = if past {
            self.exporting_before()
        } else {
            self.exporting()
        };
        let a = match self.exported_next(by, (family, prefix), best, to, &mut did) {
            Next::Nothing => return None,
            Next::Same => return last.map(|m| m.exported(past)),
            Next::As(Exported::Changed(a)) if did.is_some() => a,
            Next::As(e) => return Some(e),
        };
        let pool = &mut self.nexthops.pool;
        let new = MadeFor {
            family,
            from: best.peer,
            of: Arc::clone(&best.attrs),
            // invariant: one that has a number, or it was given back above.
            did: did?,
            attrs: if past { a } else { pool.intern(a) },
        };
        let exported = new.exported(past);
        for a in made.replace(new).into_iter().flat_map(|m| [m.attrs, m.of]) {
            pool.release(a);
        }
        Some(exported)
    }

    /// How the route `best` to `prefix` is validated on its way to `to`.
    fn egress<'a>(
        &self,
        by: Exporting<'a>,
        prefix: Prefix,
        best: &'a Route,
        to: &PeerInfo,
    ) -> Egress<'a> {
        let ours = self.cx.us.outside;
        Egress {
            // RFC 6811 §3: the state policy set is the one the route is used
            // with, here too.
            used: best.effective_rov(),
            from: (
                self.peer(best.peer).info.addr,
                self.peer(best.peer).info.kind,
            ),
            is_sent: true,
            on_link: self.on_link(best, to),
            gateway: self.gateway(best),
            same_link: self.same_link(best, to),
            prefix,
            received: best.received().as_path(),
            // With both ASes in front, ours is the one behind.
            us: (
                ours,
                (to.options.local_as)
                    .filter(|l| l.replace)
                    .map_or(ours, |l| l.asn),
            ),
            source: by.validation,
        }
    }

    /// The router that the packets of `best`, a route of our own, go to, if it is to one.
    ///
    /// Time: O(1).
    fn gateway(&self, best: &Route) -> Option<IpAddr> {
        LocalSource::of(self.peer(best.peer).info.addr)?;
        if best.attrs.forward() == Forward::Kernel {
            return match best.attrs.next_hop() {
                NextHop::Ipv4(a) if !a.is_unspecified() => Some(a.into()),
                NextHop::Ipv6 { global, .. } if !global.is_unspecified() => Some(global.into()),
                _ => None,
            };
        }
        // One that shares its packets among several has none to tell of.
        if best.goes_several_ways() {
            return None;
        }
        // Whoever is one, this router among them.
        if best.received().marks().forward == Forward::Overlay {
            return Some(best.next_hop().addr);
        }
        let hop = self.one_hop(best)?;
        (!hop.is_discard()).then_some(hop.gateway)
    }

    /// Whether the next hop of `best` is on the one link to `to`: it came over that, or, of a
    /// route of our own, its packets go there.
    ///
    /// Time: O(1).
    fn on_link(&self, best: &Route, to: &PeerInfo) -> bool {
        let Some(link) = to.options.link.interface() else {
            return false;
        };
        let from = &self.peer(best.peer).info;
        let on = match LocalSource::of(from.addr) {
            Some(_) if best.goes_several_ways() => None,
            Some(_) if best.attrs.forward() == Forward::Kernel => {
                self.gateway(best).and_then(|g| self.nexthops.interface(g))
            }
            Some(_) => self.one_hop(best).and_then(|h| h.oif),
            None => from.options.link.interface(),
        };
        on == Some(link)
    }

    /// The hop of `best`, which goes one way.
    ///
    /// Time: O(1).
    fn one_hop(&self, best: &Route) -> Option<Hop> {
        match multipath::came_with(&best.attrs) {
            Some(Hops::One(hop)) => Some(hop),
            _ => self.nexthops.hop_to(best.next_hop()),
        }
    }

    /// Whether `to` and the neighbor that `best` is from are on one link of ours.
    ///
    /// Time: O(1).
    fn same_link(&self, best: &Route, to: &PeerInfo) -> bool {
        let link = to.options.link.nearby();
        link.is_some() && link == self.peer(best.peer).info.options.link.nearby()
    }

    /// [`peer::SessionOptions::link`] of `to` as things are now, and the
    /// [`scope`](peer::SessionOptions::scope) that goes with it.
    ///
    /// Time: O(1).
    fn link(&self, to: &PeerInfo) -> (Link, Option<Ipv6Addr>) {
        let interface = self.nexthops.interface(to.addr);
        let link = match to.options.link {
            Link::Apart => return (Link::Apart, None),
            Link::Near(_) => return (Link::Near(interface), None),
            Link::Shared(_) => Link::Shared(interface),
        };
        (link, interface.and_then(|i| self.nexthops.link_scope(i)))
    }

    /// Our link-local address to give `to` with our own next hop. RFC 2545
    /// §3: "if and only if the BGP speaker shares a common subnet with the
    /// entity identified by the global IPv6 address carried in the Network
    /// Address of Next Hop field and the peer the route is being advertised
    /// to". The entity is this router.
    fn link_local(&self, to: &PeerInfo) -> Option<Ipv6Addr> {
        self.nexthops.link_local(to.local_addr, to.addr)
    }

    /// What decides on exports now.
    fn exporting(&self) -> Exporting<'_> {
        Exporting {
            past: false,
            policies: &*self.cx.policies,
            validation: &*self.cx.validation,
            summaries: &self.summaries,
            filter: None,
            members: None,
        }
    }

    /// What export makes of `best` for peer `to`, by the policies and
    /// aggregates of `by`, the current ones or, in a re-export, those before:
    /// the route's own set when the policy accepts it unchanged (RFC 4271
    /// §9.1.3), else the policy's. `None` when it is not advertised to
    /// `to`. The session rewrite of §5.1 is the encoder's
    /// (`Batch::encode`).
    fn exported(
        &self,
        by: Exporting<'_>,
        family: AddressFamily,
        prefix: Prefix,
        best: Option<&Route>,
        to: PeerId,
    ) -> Option<Exported> {
        self.exported_next(by, (family, prefix), best?, to, &mut None)
            .alone()
    }

    /// The same by `by` and nothing else, whatever the peer has been told of yet.
    fn exported_by(
        &self,
        by: Exporting<'_>,
        family: AddressFamily,
        prefix: Prefix,
        best: Option<&Route>,
        to: PeerId,
    ) -> Option<Exported> {
        self.judged_next(by, (family, prefix), best?, to, &mut None)
            .alone()
    }

    /// The same for the next of several routes, `last` being what policy did to the one
    /// before, if that had the same attributes and came from the same peer, and becoming
    /// what it did to this one. By what it was before the last change, where that is what the
    /// peer has been told by ([`Sessions::past`]).
    fn exported_next(
        &self,
        by: Exporting<'_>,
        (family, prefix): (AddressFamily, Prefix),
        best: &Route,
        to: PeerId,
        last: &mut Option<usize>,
    ) -> Next {
        let walks = !self.peer(to).walks.is_empty();
        let past = walks.then(|| self.past(to, family, prefix)).flatten();
        let Some(past) = past else {
            return self.judged_next(by, (family, prefix), best, to, last);
        };
        // The numbers of what policy did are those of the policies in use.
        *last = None;
        self.judged_next(past.instead(by), (family, prefix), best, to, &mut None)
    }

    /// What export to `to` goes by for `prefix` now ([`Sessions::past`]).
    ///
    /// Time: O(1).
    fn exporting_to(&self, to: PeerId, family: AddressFamily, prefix: Prefix) -> Exporting<'_> {
        let by = self.exporting();
        (self.past(to, family, prefix)).map_or(by, |past| past.instead(by))
    }

    fn judged_next(
        &self,
        by: Exporting<'_>,
        (family, prefix): (AddressFamily, Prefix),
        best: &Route,
        to: PeerId,
        last: &mut Option<usize>,
    ) -> Next {
        let state = self.peer(to);
        // Most peers have sent no filter, and have been told of everything.
        let is_plain = state.walks.is_empty() && state.wanted.is_empty();
        if !is_plain && (!self.reached(to, family, prefix) || !self.wants(by, to, family, prefix))
            || !self.has_member(by, to, family, &best.attrs)
        {
            return Next::Nothing;
        }
        let source = Source::of(&self.peer(best.peer).info);
        let to = &state.info;
        // The route is not offered to the policy at all when §9.2 rules
        // it out, so a policy cannot override those.
        if !export::eligible(family, source, to) {
            return Next::Nothing;
        }
        let aggregate = source.peer == LocalSource::Aggregated.addr();
        if by.summaries.hide(prefix, aggregate, to) {
            return Next::Nothing;
        }
        // RFC 9494 §4.3, and to who may have it "The LLGR_STALE community MUST NOT be
        // removed".
        let long_lived = peer::is_long_lived_stale(source.peer, &best.attrs);
        if long_lived && !to.takes_stale() {
            return Next::Nothing;
        }
        let reflected = reflection::reflected(source, to);
        // RFC 4456 §8: no route is reflected without an ORIGINATOR_ID. One
        // kept from a session before we were a reflector (a stale route,
        // RFC 4724 §4.2) has none yet. Nor into the cluster it has been in.
        if reflected && !reflection::is_for(&best.attrs, to) {
            return Next::Nothing;
        }
        let egress = self.egress(by, prefix, best, to);
        // A label goes with the destination, and an accumulated metric with more than the
        // attributes.
        let has_label = to.options.edge.labels(family) || self.swaps_label(to, family);
        let plain = !has_label && self.services.is_none() && best.attrs.aigp().is_none();
        *last = last.filter(|_| plain);
        let route = (to, family, self.cx.names.subject(prefix));
        self.say_way(by.policies, prefix, &best.attrs);
        let before = *last;
        let verdict = by.policies.export_next(route, &best.attrs, &egress, last);
        let Some(verdict) = verdict else {
            return Next::Same;
        };
        let about = (family, source, by.policies.as_in_bird());
        let (verdict, told) = with_next_hop(about, best, verdict, (&egress, to), last);
        if *last == Some(THIRD_PARTY) && before == *last {
            return Next::Same;
        }
        *last = last.filter(|_| plain);
        if by.stays(source, &best.attrs, to) {
            return Next::Nothing;
        }
        let exported = match verdict {
            Verdict::Reject => None,
            Verdict::Accept
                if best.attrs.aigp().is_some() && to.options.aigp
                    || has_label
                    || (self.services).is_some_and(|s| s.concern(family, &best.attrs, to)) =>
            {
                let mut a = best.attrs.unpack();
                if a.aigp.is_some() && to.options.aigp {
                    self.accumulate(by, family, best, &mut a, to);
                }
                if self.label(by, (family, prefix), best, &mut a, to).is_none() {
                    return Next::Nothing;
                }
                let a = Arc::<AttrSet>::from(a);
                export::permitted(family, &a, to).then_some(Exported::Changed(a))
            }
            Verdict::Accept => export::permitted(family, &best.attrs, to)
                .then(|| Exported::Own(Arc::clone(&best.attrs))),
            Verdict::Modified(mut a) => {
                // RFC 9234 §5: "The operator MUST NOT have the ability to
                // modify the procedures", and a set attribute "MUST be
                // preserved unchanged": whatever a policy made of the
                // route, the attribute is the route's own.
                a.otc = best.attrs.otc();
                a.reflection = best.attrs.reflection().map(|r| Box::new(r.clone()));
                if reflected && !by.policies.as_in_bird() {
                    reflection::keep(&best.attrs, &mut a);
                }
                if long_lived && !by.policies.as_in_bird() {
                    a.add_community(Community::LLGR_STALE);
                }
                if let Some((next_hop, forward)) = told {
                    (a.next_hop, a.marks.forward) = (next_hop, forward);
                }
                a.mark_partial(&best.attrs, LocalSource::of(source.peer).is_some());
                if a.aigp.is_some() && to.options.aigp {
                    self.accumulate(by, family, best, &mut a, to);
                    *last = None;
                }
                if self.label(by, (family, prefix), best, &mut a, to).is_none() {
                    return Next::Nothing;
                }
                let a = Arc::<AttrSet>::from(*a);
                export::permitted(family, &a, to).then_some(Exported::Changed(a))
            }
        };
        exported.map_or(Next::Nothing, Next::As)
    }

    /// Give `attrs`, made of the route `best` for `to`, the label that goes with its next hop, if
    /// `to` has routes with labels; `None` if there is none to give.
    ///
    /// RFC 8277 §3.2.1: where the next hop is left alone, the label "MUST also be left
    /// unchanged". §3.2.2: with another, "it MUST include a label or labels" of who is that. A
    /// route that came without a label is known by none to its next hop, so we are the next
    /// hop.
    fn label(
        &self,
        by: Exporting<'_>,
        (family, prefix): (AddressFamily, Prefix),
        best: &Route,
        attrs: &mut PathAttrs,
        to: &PeerInfo,
    ) -> Option<()> {
        if self.swaps_label(to, family) {
            return self.label_in_bird((family, prefix), best, attrs, to);
        }
        if !to.options.edge.labels(family) {
            if let Some(services) = self.services {
                services.offer(family, attrs, to);
            }
            return Some(());
        }
        let ours = attrs.next_hop_addr().to_canonical() == to.local_addr.to_canonical();
        if export::keeps_next_hop(family, attrs.marks.forward, to)
            && !ours
            && !attrs.nlri_rest.is_empty()
        {
            return Some(());
        }
        let next_hop = edge::labeled_next_hop(family, to)?;
        let label = match best.received().marks().forward {
            Forward::NextHop if attrs.marks.forward == Forward::NextHop => {
                // RFC 8669 §4.1: the one that the index of the prefix stands for goes first.
                let own = self.sids.label(prefix, by.past);
                own.or_else(|| self.nexthops.label(best.next_hop()))?
            }
            _ => edge::null_label(&next_hop),
        };
        attrs.next_hop = next_hop;
        attrs.nlri_rest = label.octets().into();
        Some(())
    }

    /// Whether routes of `family`, as neighbors have it, go out with the label that goes with
    /// their next hop as BIRD has it ([`Sessions::label_in_bird`]).
    fn swaps_label(&self, to: &PeerInfo, family: AddressFamily) -> bool {
        // Never those to IP prefixes of a session without labels.
        !(family.is_unicast() && to.options.edge == Edge::None)
            && self.cx.policies.as_in_bird()
            && matches!(
                Codec::of(to.options.edge.outer(family)),
                Some(Codec::Labeled { .. } | Codec::Evpn)
            )
    }

    /// [`Sessions::label`] with policies that say which next hop a neighbor is told of, as in
    /// BIRD: with our own the label that the route has here, or none (implicit null); with
    /// another the one that belongs to that.
    fn label_in_bird(
        &self,
        (family, prefix): (AddressFamily, Prefix),
        best: &Route,
        attrs: &mut PathAttrs,
        to: &PeerInfo,
    ) -> Option<()> {
        let is_ours =
            attrs.marks.next_hop || !export::keeps_next_hop(family, attrs.marks.forward, to);
        if family == AddressFamily::EVPN {
            // A static route may name this router itself, and a label with it.
            if is_ours {
                self.no_label_of_evpn(prefix, attrs);
            }
            return Some(());
        }
        if is_ours || attrs.next_hop_addr().to_canonical() == to.local_addr.to_canonical() {
            let own = attrs.extra.as_ref().and_then(|e| e.label.given());
            attrs.nlri_rest = own.unwrap_or(Label::IMPLICIT_NULL).octets().into();
            return Some(());
        }
        let from = self.peer(best.peer).info.addr;
        if LocalSource::of(from).is_some() {
            // It is the router that the packets go to.
            attrs.nlri_rest = match self.one_hop(best).map(|h| h.encap) {
                Some(Encap::Mpls(labels)) => labels.iter().flat_map(Label::octets).collect(),
                _ => Box::default(),
            };
        }
        if attrs.nlri_rest.is_empty() {
            attrs.nlri_rest = Label::IMPLICIT_NULL.octets().into();
        }
        // RFC 8277 §2.3: without the Multiple Labels Capability, which we have not, a route
        // "MUST" go with one. NOTE(interop): BIRD sends them all.
        (attrs.nlri_rest.len() == 3).then_some(())
    }

    /// Leave a route of an Ethernet VPN that goes out with our own next hop without the label, or
    /// the number of a virtual network (RFC 8365 §5.1.3), that belonged to another.
    fn no_label_of_evpn(&self, prefix: Prefix, attrs: &mut PathAttrs) {
        if let Some((_, key)) = self.cx.names.key(prefix) {
            let none = Label::IMPLICIT_NULL.to_u32();
            attrs.nlri_rest = bgpfc_wire::evpn::with_label(key, &attrs.nlri_rest, none);
        }
    }

    /// Bring the accumulated IGP metric of `attrs`, made of the route `best`
    /// for `to`, up to here.
    ///
    /// RFC 7311 §3.4.3: "If R1 does not change the next hop of the route, then
    /// R1 MUST NOT change the AIGP attribute value of the route." If it does,
    /// it adds the distance to the old one, "a non-zero amount": the interior
    /// cost, and 1 where none is known, as on a link with no IGP. §3.4.1: "A
    /// BGP speaker R MUST NOT add the AIGP attribute to any route for which R
    /// does not set itself as the next hop", which a policy may ask for.
    fn accumulate(
        &self,
        by: Exporting<'_>,
        family: AddressFamily,
        best: &Route,
        attrs: &mut PathAttrs,
        to: &PeerInfo,
    ) {
        let received = best.received();
        let old = best.next_hop();
        let ours = attrs.next_hop_addr() == to.our_addr(family);
        if export::keeps_next_hop(family, attrs.marks.forward, to) && !ours {
            if received.aigp().is_none() {
                attrs.aigp = None;
            }
            return;
        }
        // One of our own starts here, wherever it goes.
        let from = &self.peer(best.peer);
        let is_ours = LocalSource::of(from.info.addr).is_some();
        if is_ours || received.marks().forward != Forward::NextHop {
            return;
        }
        let found = || {
            if by.past {
                self.nexthops.cost_before(old)
            } else {
                self.nexthops.cost(old)
            }
        };
        let cost = from.neighbor.compares.cost.unwrap_or_else(found);
        // NOTE(interop): with BIRD, one that nobody can say is the greatest.
        let cost = match cost {
            nexthop::UNKNOWN_COST => u64::MAX,
            known => u64::from(known.max(1)),
        };
        if let Some(a) = &mut attrs.aigp {
            **a = a.plus(cost);
        }
    }

    /// What export makes of `prefix`'s best route for peer `id` going
    /// from `before` to `after`: tell the peer, at once or when its
    /// interval ends (RFC 4271 §9.2.1.1), and count what it has.
    ///
    /// A client of a route server that is kept from the best route is offered
    /// another of `dest` instead.
    fn offer(
        &mut self,
        id: PeerId,
        (family, prefix): (AddressFamily, Prefix),
        (before, after): (Option<Exported>, Option<Exported>),
        dest: Option<Dest<'_>>,
        batch: &mut Batch,
    ) {
        if !self.serves(id) {
            self.offer_only(id, family, prefix, (before, after), batch);
            return;
        }
        let (was, after) = self.choose_instead(id, (family, prefix), after, dest);
        let before = was.clone().map(Exported::Own).or(before);
        self.offer_only(id, family, prefix, (before, after), batch);
        if let Some(was) = was {
            self.nexthops.pool.release(was);
        }
    }

    /// [`offer`](Self::offer) of the best route alone.
    fn offer_only(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
        (before, after): (Option<Exported>, Option<Exported>),
        batch: &mut Batch,
    ) {
        let interval = self.peer(id).info.advertisement_interval;
        let mut pace = Pace {
            interval,
            is_behind: self.peer(id).behind.is_some(),
            now: self.at,
            jitter: &mut self.jitter,
        };
        // invariant: ids are only handed out for occupied slots.
        let state = self.peers[id.index()].as_mut().unwrap();
        let held = state
            .pacing
            .get(family)
            .and_then(|p| p.held(prefix))
            .map(|h| h.set().is_some());
        if let Some(has) = held {
            // Held back: the peer has what it was last sent, whatever the
            // route was in between, and the release compares with that.
            // Only a withdrawal goes at once.
            if after.is_none() && has {
                batch.withdraw.push(prefix);
                count(state, family, -1);
                // invariant: a held destination's pacing exists.
                let pacing = state.pacing.get_mut(family).unwrap();
                if let Some(has) = pacing.withdrew_held(prefix, &pace) {
                    self.nexthops.pool.drop_held(has);
                }
            }
            return;
        }
        match (before, after) {
            (None, None) => {}
            (Some(_), None) => {
                batch.withdraw.push(prefix);
                count(state, family, -1);
                state.pacing.or_default(family).withdrew(prefix, &pace);
            }
            (Some(b), Some(a))
                if b.is(&a)
                    || export::same_rewrite(
                        self.cx.us,
                        family,
                        b.attrs(),
                        a.attrs(),
                        &state.info,
                    ) => {}
            (before, Some(a)) => {
                let had = before.is_some();
                let pacing = state.pacing.or_default(family);
                match pacing.offer(prefix, had, &mut pace) {
                    Offer::Now => {
                        pacing.advertised(prefix, &pace);
                        if !had {
                            count(state, family, 1);
                        }
                        let a = a.intern(&mut self.nexthops.pool);
                        batch.announce(&a, prefix);
                    }
                    Offer::Hold(due) => {
                        let pool = &mut self.nexthops.pool;
                        let has = before.map(|b| {
                            let has = b.intern(pool);
                            pool.hold(&has)
                        });
                        pacing.hold(prefix, due, has);
                        if pacing.queue(prefix, due) {
                            self.deadlines.push(Reverse(Deadline {
                                at: due,
                                peer: id,
                                family,
                            }));
                        }
                    }
                }
            }
        }
    }

    /// A wake-up for `prefix` of peer `id` at `at` came due by `now`:
    /// what was held, if its interval ended.
    fn wake(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
        at: Tick,
    ) -> Option<pacing::Held> {
        let now = self.at;
        if self.peer(id).info.advertisement_interval.is_zero() {
            // The last that is held back may go.
            self.regroup();
        }
        let is_behind = self.peer(id).behind.is_some();
        let pacing = self.peer_mut(id).pacing.get_mut(family)?;
        // One that an earlier wake-up replaced: nothing to do.
        if !pacing.fired(prefix, at) {
            return None;
        }
        let wake = pacing.wake(prefix, now, is_behind);
        if let Some(again) = wake.again
            && pacing.queue(prefix, again)
        {
            self.deadlines.push(Reverse(Deadline {
                at: again,
                peer: id,
                family,
            }));
        }
        wake.released
    }

    /// The interval of a destination held for peer `id` ended (RFC 4271
    /// §9.2.1.1: "the last route selected SHALL be advertised at the end
    /// of `MinRouteAdvertisementIntervalTimer`"): send `after`, what export
    /// makes of its route now, unless the peer already has it.
    fn release(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
        held: pacing::Held,
        after: Option<Exported>,
        batch: &mut Batch,
    ) {
        let interval = self.peer(id).info.advertisement_interval;
        let pace = Pace {
            interval,
            is_behind: self.peer(id).behind.is_some(),
            now: self.at,
            jitter: &mut self.jitter,
        };
        // invariant: ids are only handed out for occupied slots.
        let state = self.peers[id.index()].as_mut().unwrap();
        let has = (held.into_set()).map(|n| self.nexthops.pool.let_go(n));
        let had = has.is_some();
        match (has.clone().map(Exported::Own), after) {
            (None, None) => {}
            (Some(_), None) => {
                batch.withdraw.push(prefix);
                count(state, family, -1);
                state.pacing.or_default(family).withdrew(prefix, &pace);
            }
            (Some(b), Some(a))
                if b.is(&a)
                    || export::same_rewrite(
                        self.cx.us,
                        family,
                        b.attrs(),
                        a.attrs(),
                        &state.info,
                    ) => {}
            (_, Some(a)) => {
                state.pacing.or_default(family).advertised(prefix, &pace);
                if !had {
                    count(state, family, 1);
                }
                let a = a.intern(&mut self.nexthops.pool);
                batch.announce(&a, prefix);
            }
        }
        if let Some(has) = has {
            self.nexthops.pool.release(has);
        }
    }

    /// Put in peer `id`'s batch what it must be sent about `prefix` when
    /// what export makes of its best route goes from `before` to `after`,
    /// with no pacing: an announcement, a withdrawal, or nothing when they
    /// are the same set or the session rewrite (RFC 4271 §5.1) makes them
    /// the same, which the peer cannot tell apart.
    fn compare(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
        before: Option<Exported>,
        after: Option<Exported>,
        batch: &mut Batch,
    ) {
        match (before, after) {
            (None, None) => {}
            (Some(_), None) => batch.withdraw.push(prefix),
            (Some(b), Some(a))
                if b.is(&a)
                    || export::same_rewrite(
                        self.cx.us,
                        family,
                        b.attrs(),
                        a.attrs(),
                        &self.peer(id).info,
                    ) => {}
            (_, Some(a)) => {
                let a = a.intern(&mut self.nexthops.pool);
                batch.announce(&a, prefix);
            }
        }
    }

    /// Encode and hand over one peer's batch for `family`.
    fn send(&mut self, id: PeerId, family: AddressFamily, mut batch: Batch, out: &mut impl Sink) {
        self.hold_to_limit(id, family, &mut batch, out);
        if !batch.is_empty() {
            self.queue_sweep(id, family);
        }
        Sessions::encode(&self.cx, &self.peer(id).info, family, &batch, out);
        for a in batch.take_sets() {
            self.nexthops.pool.release(a);
        }
        self.note_behind(out);
    }

    /// Encode the batches, in peer address and family order, and empty
    /// them.
    fn emit(&mut self, batches: &mut Batches, out: &mut impl Sink) {
        for a in batches.forget() {
            self.nexthops.pool.release(a);
        }
        self.emit_shared(batches, out);
        batches
            .own
            .sort_by_key(|(id, family, _)| (self.peer(*id).info.addr, *family));
        for (id, family, batch) in &mut batches.own {
            self.hold_to_limit(*id, *family, batch, out);
            if !batch.is_empty() {
                self.queue_sweep(*id, *family);
            }
            Sessions::encode(&self.cx, &self.peer(*id).info, *family, batch, out);
            // The sets a policy changed are held by nothing else.
            for a in batch.take_sets() {
                self.nexthops.pool.release(a);
            }
        }
        batches.own.clear();
        self.note_behind(out);
    }

    fn encode(
        cx: &Context,
        to: &PeerInfo,
        family: AddressFamily,
        batch: &Batch,
        out: &mut impl Sink,
    ) {
        if batch.is_empty() {
            return;
        }
        match batch.encode(cx.us, family, to, &cx.names) {
            Ok(Encoded { messages, unsent }) => {
                // None if every route was past the limit.
                if !messages.is_empty() {
                    out.put(Output::Send {
                        peer: to.addr,
                        messages,
                    });
                }
                if let Some(unsent) = unsent {
                    out.put(Output::NotSent {
                        peer: to.addr,
                        unsent,
                    });
                }
            }
            Err(error) => out.put(Output::EncodeFailed {
                peer: to.addr,
                error,
            }),
        }
    }
}

/// Add `delta` to the routes `state`'s Adj-RIB-Out has of `family`, and
/// let its pacing know how many that is.
fn count(state: &mut PeerState, family: AddressFamily, delta: isize) {
    let n = state.advertised.or_default(family);
    *n = n.saturating_add_signed(delta);
    let n = *n;
    state.pacing.or_default(family).note_routes(n);
}

/// Whether the best route is another one than it was.
fn another(old: Option<&Route>, new: Option<&Route>) -> bool {
    match (old, new) {
        (None, None) => false,
        (Some(a), Some(b)) => !a.same(b),
        _ => true,
    }
}

/// What export makes of a route for a peer, after another with the same attributes.
enum Next {
    /// It is not advertised.
    Nothing,
    /// What it made of the one before.
    Same,
    As(Exported),
}

impl Next {
    /// Of a route with none before it.
    fn alone(self) -> Option<Exported> {
        match self {
            Next::As(e) => Some(e),
            Next::Nothing | Next::Same => None,
        }
    }
}

/// What export makes of a route for one peer, before the session rewrite.
enum Exported {
    /// The route's own set: the policy accepted it unchanged.
    Own(Arc<AttrSet>),
    /// The set the policy changed it to, not interned until it is sent.
    Changed(Arc<AttrSet>),
}

impl Exported {
    fn attrs(&self) -> &AttrSet {
        match self {
            Exported::Own(a) | Exported::Changed(a) => a,
        }
    }

    /// The same without a label.
    fn without_label(&self) -> Exported {
        let mut a = self.attrs().unpack();
        a.nlri_rest = Box::default();
        Exported::Changed(a.into())
    }

    /// Whether both are the same route's own set.
    fn is(&self, other: &Exported) -> bool {
        matches!((self, other), (Exported::Own(a), Exported::Own(b)) if Arc::ptr_eq(a, b))
    }

    /// As an interned set.
    fn intern(self, pool: &mut AttrPool) -> Arc<AttrSet> {
        match self {
            Exported::Own(a) => a,
            Exported::Changed(a) => pool.intern(a),
        }
    }
}

/// `heap` with its capacity cut down once it is less than a quarter used,
/// so that a burst of churn does not keep its memory.
fn shrink_heap<T: Ord>(heap: &mut BinaryHeap<T>) {
    if heap.capacity() > 64 && heap.len() < heap.capacity() / 4 {
        heap.shrink_to(heap.len() * 2);
    }
}

/// What decides whether a peer gets a route, beside the route.
#[derive(Clone, Copy)]
struct Exporting<'a> {
    /// With the costs that the input being handled replaced, for what a peer
    /// has from before it.
    past: bool,
    policies: &'a dyn Policies,
    validation: &'a dyn ValidationSource,
    summaries: &'a Summaries,
    /// Its peer's filter, where that is not the one in use.
    filter: Option<&'a orf::Filter>,
    /// What the peer said of its VPNs, likewise.
    members: Option<&'a members::Members>,
}

impl Exporting<'_> {
    /// Whether the communities of a route from `source` keep it from `to`.
    ///
    /// Time: O(c), c the communities.
    fn stays(&self, source: Source, attrs: &AttrSet, to: &PeerInfo) -> bool {
        export::stays(attrs, to)
            && !(LocalSource::of(source.peer).is_some() && self.policies.as_in_bird())
    }
}

/// What Phase 2 needs of the RIB: the peers the routes name, and the
/// modes that may rank the routes by their validation verdicts.
#[derive(Clone, Copy)]
struct Decide<'a> {
    peers: &'a [Option<PeerState>],
    ranking: Ranking,
    /// Whether the third best route is to be found at once, and not later ([`backup`]).
    thirds: bool,
    /// Whether nobody follows more of a destination than its best route: no peer is sent
    /// several paths or chooses for itself, and no traffic is shared.
    best_alone: bool,
}

impl Decide<'_> {
    /// Whether the change of a destination of `family` whose best route stayed what it was
    /// makes no difference to anybody. A route of another family may count without being the
    /// best, as a route target that a peer asks for does (RFC 4684).
    ///
    /// Time: O(1).
    fn is_moot(self, family: AddressFamily) -> bool {
        self.best_alone && family.is_unicast()
    }

    fn neighbor(&self, peer: PeerId) -> &Neighbor {
        // invariant: a route's peer slot is occupied (Sessions::peer).
        &self.peers[peer.index()].as_ref().unwrap().neighbor
    }

    /// Phase 2: put the best of `dest`'s candidates first.
    fn run(self, hops: &NextHops, dest: &mut DestMut<'_>) {
        let n = dest.candidates();
        if let Some(i) = self.pick(hops, dest.view(), 0, n)
            && !self.first_stays(hops, dest.view(), i)
        {
            dest.promote(i);
        }
        dest.forget_order();
        if self.thirds {
            self.rank_all(hops, dest);
        } else {
            self.rank(hops, dest);
        }
    }

    /// Whether the first candidate, the best until now if there was one, stays it though the
    /// one at `i` beats it ([`decision::stays`]).
    ///
    /// Time: O(1).
    fn first_stays(self, hops: &NextHops, dest: Dest<'_>, i: usize) -> bool {
        let candidate = |i| (dest.candidate(i)).map(|(r, id)| self.candidate(hops, r, id));
        i != 0
            && (candidate(0).zip(candidate(i)))
                .is_some_and(|(used, other)| decision::stays(&used, &other, self.ranking))
    }

    /// Put the best of the candidates but the first second, if it is not known to be, where the
    /// destination says that it is ([`DestMut::ranked`]).
    ///
    /// Time: as [`decision::best`].
    fn rank(self, hops: &NextHops, dest: &mut DestMut<'_>) {
        if dest.ranked() == Ranked::First {
            match self.pick(hops, dest.view(), 1, dest.candidates()) {
                Some(i) => dest.rank_second(i),
                None => dest.set_ranked(Ranked::Third),
            }
        }
    }

    /// [`Decide::rank`], and the same for the third: the best route stays what it is, and the
    /// two that are to take its place, one after the other, stand behind it. And
    /// [`Decide::rank_others`].
    ///
    /// Time: as [`decision::best`].
    fn rank_all(self, hops: &NextHops, dest: &mut DestMut<'_>) {
        self.rank(hops, dest);
        if dest.ranked() == Ranked::Second {
            match self.pick(hops, dest.view(), 2, dest.candidates()) {
                Some(i) => dest.rank_third(i),
                None => dest.set_ranked(Ranked::Third),
            }
        }
        self.rank_others(hops, dest, true);
    }

    /// Where a peer may have several paths, find the best one that is not from the peer of the
    /// best, and for `both` the one after that, from a third peer, if they are not known.
    ///
    /// Time: as [`decision::best`].
    fn rank_others(self, hops: &NextHops, dest: &mut DestMut<'_>, both: bool) {
        let [next, after] = dest.others();
        if next != Other::Unknown && !(both && after == Other::Unknown) {
            return;
        }
        let first = dest.first_peer();
        let next = match next {
            Other::Unknown => self.pick_without(hops, dest.view(), [first; 2]),
            known => known,
        };
        let after = match next {
            Other::At(i) if both => {
                let peers = [first, dest.route(i).peer()];
                self.pick_without(hops, dest.view(), peers)
            }
            Other::At(_) => Other::Unknown,
            nobody => nobody,
        };
        dest.set_others([next, after]);
    }

    /// The best of the candidates that are not from these peers.
    ///
    /// Time: as [`decision::best`].
    fn pick_without(self, hops: &NextHops, dest: Dest<'_>, peers: [PeerId; 2]) -> Other {
        // On the stack for as many as there mostly are.
        let (mut few, mut many) = ([0; 32], Vec::new());
        let mut n = 0;
        for i in 0..dest.candidates() {
            if peers.contains(&dest.route(i).peer()) {
                continue;
            }
            if let Some(place) = few.get_mut(n) {
                *place = i;
            } else {
                many.push(i);
            }
            n += 1;
        }
        let at = |k: usize| few.get(k).copied().unwrap_or_else(|| many[k - few.len()]);
        let candidate = |k| {
            // invariant: below the count of candidates.
            let (route, id) = dest.candidate(at(k)).unwrap();
            self.candidate(hops, route, id)
        };
        decision::best(n, candidate, self.ranking).map_or(Other::Nobody, |k| Other::At(at(k)))
    }

    /// The best of the candidates from `from` to `to`.
    fn pick(self, hops: &NextHops, dest: Dest<'_>, from: usize, to: usize) -> Option<usize> {
        let candidate = |i: usize| {
            // invariant: below the count of candidates.
            let (route, id) = dest.candidate(from + i).unwrap();
            self.candidate(hops, route, id)
        };
        decision::best(to.saturating_sub(from), candidate, self.ranking).map(|i| from + i)
    }

    /// As [`run`](Self::run), where the first route was the best and the one
    /// at `i`, which was not, is new or another. O(1) where no MED matters:
    /// then the steps order all routes, and it is this one or the best.
    fn run_for(self, hops: &NextHops, dest: &mut DestMut<'_>, i: usize) {
        if self.meds_matter(hops, dest.view()) {
            return self.run(hops, dest);
        }
        let beats = |a: usize, b: usize| {
            let candidate = |i| (dest.candidate(i)).map(|(r, id)| self.candidate(hops, r, id));
            (candidate(a).zip(candidate(b)))
                .is_some_and(|(a, b)| decision::beats(&a, &b, self.ranking))
        };
        if !dest.route(i).is_held() && beats(i, 0) && !self.first_stays(hops, dest.view(), i) {
            dest.overtake(i);
        } else if dest.ranked() == Ranked::First {
            self.rank(hops, dest);
        } else if i > 1 && !dest.route(i).is_held() && beats(i, 1) {
            dest.rank_second(i);
        } else if i > 2 && !dest.route(i).is_held() && dest.ranked() == Ranked::Third {
            if !self.thirds {
                dest.set_ranked(Ranked::Second);
            } else if beats(i, 2) {
                dest.rank_third(i);
            }
        }
        if self.thirds {
            self.rank_all(hops, dest);
        }
    }

    /// Whether a MED can make a difference among the candidates of `dest`: one has
    /// one, and another came through the same neighboring AS. RFC 4271 §9.1.2.2
    /// c): it is "only comparable between routes learned from the same neighboring
    /// AS". Mostly without a look at their attributes.
    ///
    /// O(k), and O(k) more for each with a MED, k the routes to the destination.
    fn meds_matter(self, hops: &NextHops, dest: Dest<'_>) -> bool {
        let candidates = || dest.iter().take_while(|(r, _)| !r.is_held()).enumerate();
        let through = |r: &Packed| {
            // invariant: a route's peer slot is occupied (Sessions::peer).
            let peer = self.peers[r.peer().index()].as_ref().unwrap();
            if r.has_own_as() {
                peer.neighbor.remote_as
            } else {
                self.candidate(hops, r, 0).neighbor_as()
            }
        };
        candidates().any(|(i, (r, _))| {
            r.has_med() && {
                let asn = through(r);
                candidates().any(|(j, (other, _))| j != i && through(other) == asn)
            }
        })
    }

    /// Whether the best of `dest` may be another without the route at `i`,
    /// which is not it, or whether its peer has more routes here. O(1): a
    /// destination has at most a few routes from each peer. `meds` is
    /// [`Decide::meds_matter`].
    fn depends_on(self, hops: &NextHops, dest: Dest<'_>, i: usize, meds: bool) -> bool {
        let gone = dest.route(i);
        let mut rest = dest.iter().enumerate().filter(|(j, _)| *j != i);
        if dest.id(i) != 0 || rest.any(|(_, (r, _))| r.peer() == gone.peer()) {
            return true;
        }
        // Without a MED it has the lowest there is, and nothing to lose to.
        let candidates = (dest.iter().enumerate())
            .filter(|(j, (r, _))| *j != i && !r.is_held() && r.has_med())
            .map(|(_, (r, id))| self.candidate(hops, r, id));
        meds && !gone.is_held()
            && decision::held_others_back(&self.candidate(hops, gone, 0), candidates)
    }

    /// `route`, sent with Path Identifier `path_id`, as Phase 2 sees it.
    fn candidate<'r>(self, hops: &'r NextHops, route: &Packed, path_id: u32) -> Candidate<'r> {
        let attrs = hops.pool.attrs(route);
        let verdicts = route.verdicts();
        Candidate {
            // invariant: a route's peer slot is occupied (Sessions::peer).
            from: self.peers[route.peer().index()].as_ref().unwrap().neighbor,
            attrs,
            rov: verdicts.used(),
            aspa: verdicts.aspa(),
            path_id,
            cost: hops.cost_of(attrs),
        }
    }

    /// The candidates of `dest` level with its best, the first of them,
    /// in the order of the tie-breaks ([`decision::level`]); those of the
    /// best's neighboring AS alone unless `relax`.
    fn level<'r>(self, hops: &NextHops, dest: Dest<'r>, relax: bool) -> Vec<(&'r Packed, u32)> {
        let n = dest.candidates();
        // invariant: `i` is below the count of candidates.
        let at = |i| dest.candidate(i).unwrap();
        let of = |i| {
            let (route, id) = at(i);
            self.candidate(hops, route, id)
        };
        let mut level = decision::level(n, of, self.ranking);
        if !relax && let Some(&best) = level.first() {
            let neighbor = of(best).neighbor_as();
            level.retain(|&i| of(i).neighbor_as() == neighbor);
        }
        level.into_iter().map(at).collect()
    }
}

/// Remove every route `id` sent from `table`, a table of `family`, noting
/// each destination's best route before and after.
fn drop_routes(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    table: &mut Table,
    family: AddressFamily,
    id: PeerId,
    scratch: &mut Scratch,
) {
    table.retain(|prefix, dest| {
        if let Some(mut i) = dest.position_of_peer(id) {
            let old = nexthops.best(dest.view());
            // A peer sent with ADD-PATH has a route for each path.
            loop {
                scratch.note_touched((id, dest.id(i)), (family, prefix), true);
                let removed = nexthops.take(prefix, dest, i);
                scratch.note_removed(family, &removed);
                scratch.released.push(removed.attrs);
                scratch.released.extend(removed.received);
                match dest.position_of_peer(id) {
                    Some(next) => i = next,
                    None => break,
                }
            }
            decide.run(nexthops, dest);
            scratch.lacks_order |= dest.view().lacks_order();
            scratch.dirty.push(Dirty {
                family,
                prefix,
                old,
                new: nexthops.best(dest.view()),
                merged: false,
            });
        }
        !dest.is_empty()
    });
}

/// The Path Identifier of the `k`th prefix of a part of an UPDATE, whose
/// `ids` are as many as its prefixes or none (RFC 7911 §3).
fn path_at(ids: &[PathId], k: usize) -> u32 {
    ids.get(k).map_or(0, |i| i.0)
}

/// What the announcements of one part of an UPDATE have in common.
struct Part<'a> {
    family: AddressFamily,
    /// The peer that sent them.
    peer: PeerId,
    /// The attributes as received.
    attrs: &'a Arc<AttrSet>,
    /// The Route Origin ASN of their `AS_PATH` (RFC 6811 §2).
    origin: RouteOrigin,
    aspa: AspaState,
    /// What the peer's routes did, if they are damped.
    damper: Option<&'a damping::Damper>,
}

/// The validation state of a route for `prefix` from `origin`, if the first route there is
/// has the same origin: what the lookup of RFC 6811 §2 gives depends on these two alone,
/// and the states of all routes are those of the present validation data
/// ([`Rib::validation_changed`]), or it is not asked.
///
/// Time: O(1).
fn known_rov(
    cx: &Context,
    tables: &FamilyMap<Table>,
    pool: &AttrPool,
    (family, prefix): (AddressFamily, Prefix),
    origin: RouteOrigin,
) -> Option<RovState> {
    if !family.is_unicast() || cx.has_old_states || !cx.validation.looks() {
        return None;
    }
    let (first, _) = tables.get(family)?.get(prefix)?.iter().next()?;
    let theirs = pool.origin_at_hand(first, cx.us.outside)?;
    (theirs == origin).then(|| first.verdicts().rov())
}

/// Put the route to `prefix` with Path Identifier `path` (zero where the
/// peer `info` sends none) in the Adj-RIB-In, as import policy and
/// enforcement make of it. RFC 7911 §5: the route is the prefix with its
/// Path Identifier; a newer one for both replaces the older. Whether it is
/// kept.
fn receive(
    cx: &mut Context,
    (decide, nexthops): (Decide<'_>, &mut NextHops),
    tables: &mut FamilyMap<Table>,
    info: &PeerInfo,
    part: &Part<'_>,
    (prefix, path): (Prefix, u32),
    scratch: &mut Scratch,
) -> bool {
    #[cfg(feature = "profiling")]
    let _span = bgpfc_prof::Timer::start(&bgpfc_prof::metrics::RIB_INSERT);
    let family = part.family;
    let rov = known_rov(cx, tables, &nexthops.pool, (family, prefix), part.origin)
        .unwrap_or_else(|| cx.validation.rov(prefix, part.origin));
    let damped = (part.damper).is_some_and(|d| d.suppresses(family, prefix, path));
    let unicast = Unicast {
        tables,
        peers: decide.peers,
        pool: &nexthops.pool,
    };
    cx.flows.learn(unicast, &cx.names, family, prefix);
    let unused = unused(&cx.flows, prefix, info, part.attrs, damped);
    let judged = judge(
        (&*cx.policies, scratch.made.of(info.addr)),
        cx.acting,
        &mut *nexthops,
        info,
        &To {
            family,
            subject: cx.names.subject(prefix),
            key: cx.names.key(prefix).map(|(_, key)| key),
            prefix,
            path,
        },
        part.attrs,
        (rov, part.aspa, unused),
    );
    if let Some(route) = judged.into_route(part.attrs, part.peer, Verdicts::new(rov, part.aspa)) {
        if route.held == Some(Held::OffLink) {
            scratch.input.off_link += 1;
            scratch
                .off_link
                .get_or_insert((family, prefix, route.next_hop().addr));
        }
        let is_rejected = route.held == Some(Held::Policy);
        let again = scratch.input.duplicate_announcements;
        let table = tables.or_default(family);
        let route = (route, path);
        announce(decide, nexthops, table, family, prefix, route, scratch);
        if is_rejected && scratch.input.duplicate_announcements == again {
            scratch.input.rejected += 1;
        }
        true
    } else {
        let table = tables.get_mut(family);
        turn_away(
            decide,
            nexthops,
            table,
            (family, prefix),
            (part.peer, path),
            scratch,
        );
        false
    }
}

/// The route that `from` has just sent to `prefix` is not kept, and one it sent before goes
/// too: the new announcement replaced it. Noted, so that a later import policy that may take it
/// asks the peer for it (RFC 2918, [`Rib::reimport`]).
#[inline(never)]
fn turn_away(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    table: Option<&mut Table>,
    (family, prefix): (AddressFamily, Prefix),
    from: (PeerId, u32),
    scratch: &mut Scratch,
) {
    scratch.note_filtered(family);
    scratch.input.rejected += 1;
    if let Some(table) = table {
        withdraw(decide, nexthops, table, family, prefix, from, scratch);
    }
}

/// Why the routes of one part of an UPDATE are not kept in the
/// Adj-RIB-In, whatever import policy would make of them.
enum Refused {
    /// RFC 4271 §6.3 a): their next hop is our own address.
    NextHop(NextHop),
    /// What they say of tunnels is malformed, or an SR Policy lacks what it
    /// needs (RFC 9012 §13, RFC 9830 §5): treated as withdrawn.
    Tunnels,
    /// RFC 9234 §5: they are route leaks, with this AS in the Only to
    /// Customer attribute.
    Leak(Asn),
    /// RFC 4271 §9.1.2, §6.3: an AS loop, or the wrong leftmost AS. RFC
    /// 4456 §8: a route a reflector sent back to where it came from. Routine
    /// on a network that works, so not reported.
    Looped(Arc<AttrSet>, Option<Loop>),
}

/// What a route is to.
struct To<'a> {
    family: AddressFamily,
    /// What policy is asked about ([`Names::subject`]).
    subject: Prefix,
    /// What names the destination, if that is no IP prefix.
    key: Option<&'a [u8]>,
    /// The destination, and the number of the route to it.
    prefix: Prefix,
    path: u32,
}

/// What says that a route has been here before.
#[derive(Clone, Copy)]
enum Loop {
    /// Our AS in its `AS_PATH`.
    As,
    /// Our `CLUSTER_ID` in its `CLUSTER_LIST`.
    Cluster,
    /// Our BGP Identifier as its `ORIGINATOR_ID`.
    Originator,
}

impl Refused {
    /// The `prefixes` of `family` that the peer `info` sent are not kept in the Adj-RIB-In, and
    /// what it sent before for them goes too: the new announcement replaced it, and keeping it
    /// would keep what the peer no longer advertises (RFC 7606 §6 on discarding UPDATEs).
    #[inline(never)]
    fn apply(
        self,
        (decide, nexthops, table): (Decide<'_>, &mut NextHops, Option<&mut Table>),
        info: &PeerInfo,
        (family, (prefixes, ids), id): (AddressFamily, (Vec<Prefix>, Vec<PathId>), PeerId),
        scratch: &mut Scratch,
    ) {
        // invariant: an UPDATE has no more than 65535 octets.
        scratch.input.refused += prefixes.len() as u64;
        let paths = (&prefixes[..], &ids[..]);
        withdraw_each(decide, nexthops, table, family, paths, id, scratch);
        self.note(info, family, prefixes, scratch);
    }

    /// Note what the caller is to report of the `prefixes` of `family` that
    /// `from` sent.
    fn note(
        self,
        from: &PeerInfo,
        family: AddressFamily,
        prefixes: Vec<Prefix>,
        scratch: &mut Scratch,
    ) {
        match (self, prefixes.first()) {
            (Refused::NextHop(next_hop), _) => scratch.ignored.push(Output::InvalidNextHop {
                peer: from.addr,
                family,
                next_hop,
                prefixes,
            }),
            (Refused::Leak(otc), Some(&first)) => scratch.ignored.push(Output::RouteLeak {
                peer: from.addr,
                family,
                otc,
                routes: prefixes.len(),
                first,
            }),
            (Refused::Tunnels, _) => scratch.ignored.push(Output::BadTunnels {
                peer: from.addr,
                family,
                routes: prefixes.len(),
            }),
            (Refused::Leak(_), None) => {}
            (Refused::Looped(attrs, by), _) => {
                scratch.released.push(attrs);
                let input = &mut scratch.input;
                match by {
                    Some(Loop::As) => input.as_loops += 1,
                    Some(Loop::Cluster) => input.cluster_loops += 1,
                    Some(Loop::Originator) => input.originator_loops += 1,
                    // The wrong leftmost AS.
                    None => {}
                }
            }
        }
    }
}

/// The attributes, as received, of the routes of one part of an UPDATE
/// from the peer `info`, or why they are not kept.
fn admit(
    cx: &Context,
    pool: &mut AttrPool,
    info: &PeerInfo,
    message: &UpdateMessage,
    part: attrs::Announced<'_>,
) -> Result<Arc<AttrSet>, Refused> {
    let family = part.family;
    let next_hop = on_link(part.next_hop, info)?;
    // RFC 4271 §6.3 a): a next hop that is the receiving speaker's own
    // address is semantically incorrect, and RFC 4760 §3 holds
    // MP_REACH_NLRI next hops to the same rule. "The error SHOULD be
    // logged, and the route SHOULD be ignored", with no NOTIFICATION: the
    // caller logs the output.
    if info.is_own_address(&next_hop) {
        return Err(Refused::NextHop(next_hop));
    }
    let mut built = PathAttrs::from_update(message, next_hop);
    built.nlri_rest = part.rest.into();
    if family.is_unicast() {
        // RFC 9234 §5 ingress, once for this part of the UPDATE. A leak is not
        // kept, as for the checks below: no import policy may make it eligible
        // ("The operator MUST NOT have the ability to modify the procedures").
        otc::receive(info, &mut built).map_err(Refused::Leak)?;
    } else {
        built.marks.forward = Forward::of(family, cx.policies.as_in_bird());
        built.marks.preferred = members::echoes(family, info);
    }
    reflection::receive(info, &mut built);
    // RFC 7311 §3.3: on a session for which it is disabled, "quietly
    // ignored and not passed along".
    if !info.options.aigp {
        built.aigp = None;
    }
    built.drop_foreign_characteristics(Some((info.router_id, info.remote_as)));
    if info.options.sr_domain == SrDomain::Outside {
        built.leave_sr_domain();
    }
    if !built.check_tunnels(family) {
        return Err(Refused::Tunnels);
    }
    // RFC 8669 §4.1, §6: without a Label-Index TLV it "MUST be considered to be "invalid"",
    // and ignored, where there is a label.
    if info.options.edge.labels(family)
        && !built.nlri_rest.is_empty()
        && !(built.unknown_value(tunnel::PREFIX_SID)).is_some_and(tunnel::has_label_index)
    {
        built.remove_unknown(tunnel::PREFIX_SID);
    }
    let attrs = pool.intern(built);
    // RFC 4271 §9.1.2: a route whose AS_PATH contains our AS is an AS loop
    // and is excluded from Phase 2. RFC 4271 §6.3 and RFC 7606 §7.2: on an
    // external session the leftmost AS must be the peer's, else the route
    // is treated as withdrawn. Not from a route server, which leaves its own
    // AS out (RFC 7947 §2.2.2.1): the check "MUST allow this check to be
    // disabled and SHOULD allow the check to be disabled on a per-peer
    // basis" (§2.2.2.2); draft-ietf-sidrops-aspa-verification-29
    // §5.1 calls that the "standard exception". Neither kind is kept in the
    // Adj-RIB-In: no import policy can make it usable, and our AS is fixed
    // for the life of the RIB.
    //
    // NOTE(interop): without the check a path may be empty as well, as in BIRD.
    // RFC 4271 §5.1.2 has an external speaker put its AS there, and names
    // nothing for one that gets a path without; RFC 7606 §7.2 does not have it
    // among the malformed ones. A route server's names an AS all the same.
    let leftmost_ok = info.kind == PeerKind::Internal
        || info.options.any_first_as
        || attrs
            .as_path()
            .first_asn()
            .is_some_and(|asn| asn == info.remote_as || info.role == Some(Role::RouteServerClient));
    // Of the ASes we are in, the one the neighbor knows us by as well
    // (RFC 7705 §3.3): its own path does not come through us.
    let known_as = info.known_as(cx.us);
    let is_there = cx.us.are_in(attrs.as_path())
        || (known_as != cx.us.member && attrs.as_path().contains(known_as));
    let us_again = is_there && {
        let ours = |a: &Asn| [cx.us.member, cx.us.outside, known_as].contains(a);
        let times = attrs.as_path().asns().filter(ours).count();
        times > usize::from(info.options.own_as) && info.options.own_as < u8::MAX
    };
    let by = if us_again {
        Some(Loop::As)
    } else {
        reflection::looped(cx.router_id, info, &attrs)
    };
    if by.is_some() || !leftmost_ok {
        return Err(Refused::Looped(attrs, by));
    }
    Ok(attrs)
}

/// Remove the route peer `id` sent for `prefix` with Path Identifier
/// `path` (zero where it sends none), if there is one, and note the
/// destination's best route before and after.
fn withdraw(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    table: &mut Table,
    family: AddressFamily,
    prefix: Prefix,
    from: (PeerId, u32),
    scratch: &mut Scratch,
) -> bool {
    let at = (family, prefix, from);
    match Ipv4Key::new(prefix) {
        Some(k) => withdraw_in(decide, nexthops, table.v4(), k, at, scratch),
        None => withdraw_in(decide, nexthops, table.v6(), prefix, at, scratch),
    }
}

/// [`withdraw`] for each of the `prefixes` of one part of an UPDATE, with
/// the Path Identifiers `ids` that go with them, if there is a table.
fn withdraw_each(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    table: Option<&mut Table>,
    family: AddressFamily,
    (prefixes, ids): (&[Prefix], &[PathId]),
    id: PeerId,
    scratch: &mut Scratch,
) {
    if let Some(table) = table {
        for (k, &prefix) in prefixes.iter().enumerate() {
            let from = (id, path_at(ids, k));
            withdraw(decide, nexthops, table, family, prefix, from, scratch);
        }
    }
}

fn withdraw_in<K: Key>(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    mut map: Half<'_, K>,
    key: K,
    (family, prefix, (id, path)): (AddressFamily, Prefix, (PeerId, u32)),
    scratch: &mut Scratch,
) -> bool {
    let Some(mut dest) = map.get_mut(key) else {
        return false;
    };
    let dest = &mut dest;
    let Some(i) = dest.position(id, path) else {
        return false;
    };
    let before = BestBefore::of(nexthops, dest.view(), Some(i));
    // Without a MED that tells some apart the steps order all routes: the best one stays it, and
    // the others keep their order.
    // And if the best one goes itself, the next is the best then, and has been chosen already.
    let is_settled = if before.stays() {
        !decide.meds_matter(nexthops, dest.view())
    } else {
        i == 0 && !dest.route(i).is_held() && dest.ranked() > Ranked::First
    };
    let ranked = dest.ranked_without(i, false);
    let removed = nexthops.take(prefix, dest, i);
    if scratch.damps {
        let key = (family, prefix, path);
        scratch.flaps.push((key, damping::Event::Withdrawn));
    }
    scratch.touch((id, path), (family, prefix), Some(&removed), None);
    scratch.note_removed(family, &removed);
    scratch.released.push(removed.attrs);
    scratch.released.extend(removed.received);
    if is_settled {
        dest.set_ranked(ranked.max(dest.ranked()));
        if decide.thirds {
            decide.rank_all(nexthops, dest);
        } else {
            decide.rank(nexthops, dest);
        }
    } else {
        decide.run(nexthops, dest);
    }
    scratch.lacks_order |= dest.view().lacks_order();
    if before.is_still(dest.view()) && decide.is_moot(family) {
        return true;
    }
    let old = before.route(nexthops, dest.view());
    let new = nexthops.best(dest.view());
    if dest.is_empty() {
        map.remove(key);
    }
    scratch.dirty.push(Dirty {
        family,
        prefix,
        old,
        new,
        merged: false,
    });
    true
}

/// The best route of a destination before a route to it came, went or was replaced.
enum BestBefore {
    /// It is not the one that is changed, so it stays among the routes there: what it is
    /// told apart by.
    Stays(pool::Mark),
    /// There was none, or the change is of itself.
    Was(Option<Route>),
}

impl BestBefore {
    /// The best of `dest`, of which the route at `at` is to be changed, or none.
    ///
    /// Time: O(1).
    fn of(nexthops: &NextHops, dest: Dest<'_>, at: Option<usize>) -> BestBefore {
        match dest.best() {
            // The best is the first.
            Some(best) if at != Some(0) => BestBefore::Stays(best.mark()),
            _ => BestBefore::Was(nexthops.best(dest)),
        }
    }

    /// Whether there was one, other than the one that is changed.
    fn stays(&self) -> bool {
        matches!(self, BestBefore::Stays(_))
    }

    /// Whether it is still the best, in the same state.
    ///
    /// Time: O(1).
    fn is_still(&self, dest: Dest<'_>) -> bool {
        matches!(self, BestBefore::Stays(mark) if dest.best().is_some_and(|b| b.mark() == *mark))
    }

    /// What it was.
    ///
    /// Time: O(k), k the routes to the destination, if there is another now.
    fn route(self, nexthops: &NextHops, dest: Dest<'_>) -> Option<Route> {
        match self {
            BestBefore::Stays(mark) => {
                let best = dest.iter().map(|(r, _)| r).find(|r| r.mark() == mark);
                best.map(|r| nexthops.pool.used(r))
            }
            BestBefore::Was(route) => route,
        }
    }
}

/// Add or replace the route `route`'s peer sent for `prefix` with Path
/// Identifier `path` (zero where it sends none), and note the destination's
/// best route before and after.
fn announce(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    table: &mut Table,
    family: AddressFamily,
    prefix: Prefix,
    route: (Route, u32),
    scratch: &mut Scratch,
) {
    let at = (family, prefix);
    match Ipv4Key::new(prefix) {
        Some(k) => announce_in(decide, nexthops, table.v4(), k, at, route, scratch),
        None => announce_in(decide, nexthops, table.v6(), prefix, at, route, scratch),
    }
}

/// `route` is what the peer has now in place of its route at `i` of `dest`, the destination
/// `prefix`. Apart from [`announce_in`], as a peer that sends its table has none there.
///
/// Time: O(k), k the routes to the destination.
#[inline(never)]
fn replace(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    (dest, i): (&mut DestMut<'_>, usize),
    (family, prefix): (AddressFamily, Prefix),
    (route, path): (&Route, u32),
    scratch: &mut Scratch,
) {
    let r = dest.route(i);
    scratch.note_added(family, route);
    if scratch.damps && !nexthops.pool.came_with(r, route.received()) {
        let key = (family, prefix, path);
        scratch.flaps.push((key, damping::Event::Changed));
    }
    let (key, was) = (route.next_hop(), nexthops.pool.next_hop(r));
    if key != was {
        // The other routes decide whether the destination
        // gains the one and keeps the other.
        let first = !dest.has_next_hop(&nexthops.pool, key, Some(i));
        nexthops.link(key, prefix, first);
        let last = !dest.has_next_hop(&nexthops.pool, was, Some(i));
        nexthops.unlink(was, prefix, last);
    }
    let packed = nexthops.pack(route, decide.neighbor(route.peer));
    let replaced = nexthops.pool.unpack(dest.replace(i, packed));
    scratch.touch(
        (route.peer, path),
        (family, prefix),
        Some(&replaced),
        Some(route),
    );
    scratch.note_removed(family, &replaced);
    scratch.released.push(replaced.attrs);
    scratch.released.extend(replaced.received);
}

#[inline(never)]
fn announce_in<K: Key>(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    mut map: Half<'_, K>,
    key: K,
    (family, prefix): (AddressFamily, Prefix),
    (route, path): (Route, u32),
    scratch: &mut Scratch,
) {
    let (old, new) = match map.get_mut(key) {
        None => {
            // A new destination: its one route is the best, unless it is
            // held.
            let new = route.held.is_none().then(|| route.clone());
            nexthops.link(route.next_hop(), prefix, true);
            scratch.note_added(family, &route);
            scratch.touch((route.peer, path), (family, prefix), None, Some(&route));
            let packed = nexthops.pack(&route, decide.neighbor(route.peer));
            map.insert_new(key, packed, path);
            (None, new)
        }
        Some(mut dest) => {
            let dest = &mut dest;
            let from = (route.peer, path);
            let at = dest.position(route.peer, path);
            let before = BestBefore::of(nexthops, dest.view(), at);
            if let Some(i) = at {
                let r = dest.route(i);
                // A stale route the peer sends again is no longer stale,
                // though it is the same route (RFC 4724 §4.2).
                if !r.is_stale() && nexthops.pool.is(r, &route) {
                    // An implicit re-announcement of the same route.
                    scratch.input.duplicate_announcements += 1;
                    return;
                }
                replace(
                    decide,
                    nexthops,
                    (dest, i),
                    (family, prefix),
                    (&route, path),
                    scratch,
                );
            } else {
                let key = route.next_hop();
                let first = !dest.has_next_hop(&nexthops.pool, key, None);
                nexthops.link(key, prefix, first);
                scratch.note_added(family, &route);
                scratch.touch((route.peer, path), (family, prefix), None, Some(&route));
                let packed = nexthops.pack(&route, decide.neighbor(route.peer));
                dest.push(packed, path);
            }
            match dest.position(from.0, from.1) {
                Some(i) if before.stays() => decide.run_for(nexthops, dest, i),
                _ => decide.run(nexthops, dest),
            }
            scratch.lacks_order |= dest.view().lacks_order();
            if before.is_still(dest.view()) && decide.is_moot(family) {
                return;
            }
            (
                before.route(nexthops, dest.view()),
                nexthops.best(dest.view()),
            )
        }
    };
    scratch.dirty.push(Dirty {
        family,
        prefix,
        old,
        new,
        merged: false,
    });
}

/// Merge the entries for a destination an UPDATE touched twice into the
/// first: the best route before the first change and after the last.
/// Only a withdrawal and then an announcement of the same prefix touch a
/// destination twice (a prefix in both the withdrawn routes and the NLRI,
/// say): withdrawing again finds no route, and announcing again the same
/// interned route changes nothing. So the entries of the first
/// `withdrawn` are sorted and each later one looked up among them, which
/// costs nothing for an UPDATE that only announces or only withdraws.
fn merge_repeats(dirty: &mut [Dirty], withdrawn: usize, order: &mut Vec<u32>) {
    if withdrawn == 0 || withdrawn == dirty.len() {
        return;
    }
    let key = |d: &Dirty| (d.family, d.prefix);
    order.clear();
    // invariant: one UPDATE has fewer than 2^32 prefixes.
    order.extend(0..u32::try_from(withdrawn).unwrap());
    order.sort_unstable_by_key(|&i| key(&dirty[i as usize]));
    for j in withdrawn..dirty.len() {
        let found = order.binary_search_by_key(&key(&dirty[j]), |&i| key(&dirty[i as usize]));
        if let Ok(k) = found {
            let first = order[k] as usize;
            dirty[first].new = dirty[j].new.take();
            dirty[j].merged = true;
        }
    }
}

/// Merge every set of entries for one destination into its first, as
/// [`merge_repeats`] does for those of one UPDATE: after the routes of a
/// peer over its prefix limit are dropped, a destination its UPDATE
/// changed is changed again.
fn merge_all(dirty: &mut [Dirty], order: &mut Vec<u32>) {
    let key = |d: &Dirty| (d.family, d.prefix);
    order.clear();
    // invariant: fewer than 2^32 destinations.
    order.extend(0..u32::try_from(dirty.len()).unwrap());
    // Stable: the first of each destination stays first.
    order.sort_by_key(|&i| key(&dirty[i as usize]));
    let mut i = 0;
    while i < order.len() {
        let k = key(&dirty[order[i] as usize]);
        let mut j = i + 1;
        while j < order.len() && key(&dirty[order[j] as usize]) == k {
            j += 1;
        }
        if j - i > 1 {
            let (first, last) = (order[i] as usize, order[j - 1] as usize);
            dirty[first].new = dirty[last].new.take();
            for &m in &order[i + 1..j] {
                dirty[m as usize].merged = true;
            }
        }
        i = j;
    }
}

/// What import policy makes of a route (see [`judge`]).
enum Judged {
    /// A candidate for Phase 2, with these attributes, used with the
    /// validation state policy set, if it set one.
    Accepted {
        attrs: Arc<AttrSet>,
        rov_set: Option<RovState>,
    },
    /// Held in the Adj-RIB-In, and no candidate, for why `by` says;
    /// used with the validation state policy set, if it set one.
    Held { by: Held, rov_set: Option<RovState> },
    /// Admitted as for `Accepted`, but held for its next hop, `by`
    /// [`Held::NextHop`] or [`Held::OffLink`], or because it flaps
    /// ([`Held::Damped`]): it keeps these attributes, so that it is a candidate
    /// as it is once that has changed.
    Unresolved {
        by: Held,
        attrs: Arc<AttrSet>,
        rov_set: Option<RovState>,
    },
    /// Rejected whatever the route's validation state: not kept.
    Dropped,
}

impl Judged {
    /// The route `peer` sent with `received`, as import policy judged it,
    /// with `verdicts`; `None` when it is not
    /// kept.
    fn into_route(
        self,
        received: &Arc<AttrSet>,
        peer: PeerId,
        verdicts: Verdicts,
    ) -> Option<Route> {
        let (attrs, rov_set, held) = match self {
            Judged::Accepted { attrs, rov_set } => (attrs, rov_set, None),
            Judged::Held { by, rov_set } => (Arc::clone(received), rov_set, Some(by)),
            Judged::Unresolved { attrs, rov_set, by } => (attrs, rov_set, Some(by)),
            Judged::Dropped => return None,
        };
        let received = (!Arc::ptr_eq(&attrs, received)).then(|| Arc::clone(received));
        Some(Route {
            attrs,
            received,
            peer,
            verdicts: verdicts.with_set(rov_set),
            held,
            // The peer has just sent it: not a stale route (RFC 4724 §4.2).
            stale: false,
        })
    }
}

/// RFC 4271 §9.1.1: import policy decides whether a route `info`'s peer
/// sent for `prefix` of `family`, with `attrs` as received and validation
/// state `rov`, is a candidate for Phase 2, with which attributes, and,
/// RFC 6811 §3, with which validation state it is used; then `startup`
/// and `enforcement` decide whether that state may be a candidate.
///
/// RFC 6811 §2: "An implementation MUST NOT exclude a route from the
/// Adj-RIB-In ... as a side effect of its validation state, unless
/// explicitly configured to do so", and §4 runs the decision process
/// again when the state changes. So a route policy rejects is put to it
/// again with each other state, and is held ([`Held::Policy`]) when one of
/// them would make policy accept it: once its state changes it is taken
/// without a ROUTE-REFRESH. A route policy rejects whatever its state is
/// dropped, as rejected routes were before validation existed: no change
/// of state can bring it back, and holding it would let a filtered peer
/// fill memory, past any `maximum-prefix`, with routes nothing uses. Only
/// a change of import policy can, and [`Rib::reimport`] then asks the
/// peer for it again (RFC 4271 §3 (b), RFC 2918). A
/// policy that does not read the state ([`Policies::import_reads_rov`])
/// rejects with every state what it rejects with one, so it is not asked
/// again: a filtered table costs one question per route, not four.
///
/// A route policy accepts but whose state `enforcement` rules out (RFC
/// 6811 §5, "rejecting all "invalid" routes", configured) is held
/// ([`Held::Enforcement`]) whatever the other states would give: a change
/// of state or of the enforcement mode, which a reload makes with no
/// ROUTE-REFRESH, may bring it back, and the Adj-RIB-In keeps it as RFC
/// 6811 §2 asks. Policy alone decides what is kept, so that costs no
/// further question to policy.
///
/// A route policy accepts that has not been validated yet, used with
/// state `disabled`, is held likewise ([`Held::Startup`]) under
/// [`Startup::Hold`], the operator's explicit configuration to use no
/// route before validation data judges it (RFC 6811 §2). The state
/// import policy sets is the one used, as for `enforcement`, so a route
/// policy gives a state is not held; nor is one policy holds for its
/// state, which stays [`Held::Policy`]. Its first lookup with data gives
/// it a state, and judges it again (RFC 6811 §4).
///
/// A route whose ASPA verdict `aspa` the ASPA mode rules out is held last
/// of these ([`Held::Aspa`]). Policy does not see the verdict, so it says
/// nothing of what is kept.
///
/// A route all of that admits is a candidate if its next hop, as import
/// policy left it, resolves in the kernel's routing table, and is held
/// ([`Held::NextHop`]) with the policy's attributes if it does not (RFC
/// 4271 §9.1.2: "If the `NEXT_HOP` attribute of a BGP route depicts an
/// address that is not resolvable ... the BGP route MUST be excluded from
/// the Phase 2 decision function"). The validation rules come first: they
/// are Phase 1, policy and the operator's configuration, and
/// resolvability is a Phase 2 exclusion. A next hop not seen before is
/// resolved here, so the decision never waits for one.
///
/// Every route reaches the candidates through here, whatever made it
/// worth deciding again, but for a change of the kernel's table, which
/// moves routes between the candidates and [`Held::NextHop`] alone
/// ([`Rib::kernel`]).
fn judge(
    (policies, made): (&dyn Policies, &mut Option<Made>),
    acting: Acting,
    nexthops: &mut NextHops,
    info: &PeerInfo,
    to: &To<'_>,
    attrs: &Arc<AttrSet>,
    (rov, aspa, unused): (RovState, AspaState, Option<Held>),
) -> Judged {
    // RFC 7705 §3.3: "The router SHOULD append the configured "Local AS" ASN
    // in the AS_PATH attribute before installing the route or advertising
    // the UPDATE to an iBGP neighbor." The Adj-RIB-In keeps the path as
    // received, which is what validation and the checks of the leftmost AS
    // are about.
    let (family, prefix) = (to.family, to.subject);
    let migrated = info.prepended_inbound().map(|asn| {
        let mut a = attrs.unpack();
        a.as_path = a.as_path.prepend(asn);
        Arc::<AttrSet>::from(a)
    });
    let seen = migrated.as_ref().unwrap_or(attrs);
    // The other routes of an UPDATE have the same attributes, of which policy mostly makes
    // the same.
    say_to(policies, nexthops, info, to, seen);
    let before = made.as_ref().filter(|m| m.is_of(info.addr, family, attrs));
    let mut did = before.map(|m| m.did);
    let (verdict, rov_set, undamped) =
        policies.import_next((info, family, prefix), seen, rov, &mut did);
    let known = before.filter(|_| verdict.is_none());
    let attrs = match verdict.unwrap_or(Verdict::Accept) {
        _ if known.is_some() => {
            // invariant: just asked.
            Arc::clone(&known.unwrap().attrs)
        }
        Verdict::Accept => migrated.map_or_else(|| Arc::clone(attrs), |a| nexthops.pool.intern(a)),
        Verdict::Modified(a) => {
            made_by_import((policies, made), nexthops, (info, family), attrs, (did, *a))
        }
        Verdict::Reject => return rejected(policies, (info, family, prefix), seen, rov),
    };
    let used = rov_set.unwrap_or(rov);
    // Our own routes are not held for what validation says of them: that
    // is ours to mend, and nobody else's prefix (RFC 6811 §2).
    let ours = LocalSource::of(info.addr).is_some();
    let judged = family.is_unicast() && !ours;
    let Some(by) = acting.holds(used, aspa).filter(|_| judged) else {
        // Before the next hop is asked for: it is judged again when it is
        // released.
        if let Some(by) = unused.filter(|by| *by != Held::Damped || !undamped) {
            return Judged::Unresolved { by, attrs, rov_set };
        }
        let labeled = nexthops.labeled(info, (family, to.prefix, to.path), attrs);
        let Some(attrs) = labeled else {
            return Judged::Dropped;
        };
        return match nexthops.holds_route(&attrs, to.prefix, info) {
            None => Judged::Accepted { attrs, rov_set },
            Some(by) => Judged::Unresolved { by, attrs, rov_set },
        };
    };
    // Held as received, like any held route: the set policy made of it
    // goes back to the interner.
    nexthops.pool.release(attrs);
    Judged::Held { by, rov_set }
}

/// The attributes that import policy made `a` of `attrs`, those of a route of `family` from
/// `info`, by its number `did` if it has one, as they are kept.
///
/// Apart from [`judge`], as few routes come here and it is much code: what is done for every
/// route is to be together in the instruction cache.
///
/// Time: O(a), a the size of the attributes.
#[inline(never)]
fn made_by_import(
    (policies, made): (&dyn Policies, &mut Option<Made>),
    nexthops: &mut NextHops,
    (info, family): (&PeerInfo, AddressFamily),
    attrs: &Arc<AttrSet>,
    (did, mut a): (Option<usize>, PathAttrs),
) -> Arc<AttrSet> {
    // RFC 9234 §5: the ingress procedure has run, and no policy may
    // undo it or change the attribute (see `exported`).
    a.otc = attrs.otc();
    // Nor make a stale route a fresh one (RFC 9494 §4.3), but with filters of BIRD's,
    // where they may.
    if peer::is_long_lived_stale(info.addr, attrs) && !policies.as_in_bird() {
        a.add_community(Community::LLGR_STALE);
    }
    // The mark of a MED export policy set (RFC 4271 §5.1.4).
    let ours = LocalSource::of(info.addr).is_some();
    a.mark_partial(attrs, ours);
    // One of a route of our own is ours whoever set it.
    a.marks.med = ours && a.med.is_some() && !policies.as_in_bird();
    if !family.is_unicast() {
        a.marks.forward = attrs.forward();
    } else if ours && a.marks.forward == Forward::NextHop && attrs.forward() != Forward::NextHop {
        a.marks.forward = Forward::Kernel;
    }
    // Nor does it reach the reflection attributes (RFC 4456 §10),
    // and the next hop's mark is export policy's too.
    a.marks.next_hop = false;
    a.reflection = attrs.reflection().map(|r| Box::new(r.clone()));
    a.signed = attrs.signed().map(|s| Box::new(s.clone()));
    let a = nexthops.pool.intern(a);
    if let Some(did) = did {
        let last = made.replace(Made {
            peer: info.addr,
            family,
            of: Arc::clone(attrs),
            did,
            attrs: Arc::clone(&a),
        });
        if let Some(last) = last {
            nexthops.pool.release(last.attrs);
            nexthops.pool.release(last.of);
        }
    }
    a
}

/// What becomes of the route from `info` to `prefix` with `seen` that import policy rejects
/// with the state `rov`. Apart from [`judge`] as [`made_by_import`] is.
///
/// Time: as policy, for each state that it may have.
#[inline(never)]
fn rejected(
    policies: &dyn Policies,
    (info, family, prefix): (&PeerInfo, AddressFamily, Prefix),
    seen: &AttrSet,
    rov: RovState,
) -> Judged {
    let admitted = policies.import_reads_rov(info)
        && RovState::ALL.into_iter().filter(|s| *s != rov).any(|s| {
            !matches!(
                policies.import(info, family, prefix, seen, s).verdict,
                Verdict::Reject
            )
        });
    // Nor may one be lost for what is known of its signatures (RFC 8205 §5).
    let admitted = admitted
        || bgpsec::with_other_verdicts(seen).any(|a| {
            let import = policies.import(info, family, prefix, &a, rov);
            !matches!(import.verdict, Verdict::Reject)
        });
    // It may take it with other data.
    let admitted = admitted || policies.import_checks(info) != Checks::default();
    if admitted || info.options.rejected == Rejected::Held {
        Judged::Held {
            by: Held::Policy,
            rov_set: None,
        }
    } else {
        Judged::Dropped
    }
}

/// Tell `policies` of the route from `info` to `to` with `attrs` what they may ask besides:
/// where it goes, and what names the destination.
fn say_to(
    policies: &dyn Policies,
    nexthops: &NextHops,
    info: &PeerInfo,
    to: &To<'_>,
    attrs: &AttrSet,
) {
    if policies.asks_ways() {
        // As with BIRD, where a route with a next hop to be looked for goes is not known yet.
        let known = info.options.on_link_next_hops || LocalSource::of(info.addr).is_some();
        let way = if known {
            nexthops.way(to.prefix, attrs)
        } else {
            (None, None)
        };
        policies.goes(way.0, way.1);
    }
    if let Some(key) = to.key {
        policies.names(to.family, key);
    }
}

/// Why the route to `prefix` that `info` sent with `attrs` is not to be used
/// though policy takes it: it has flapped too much, or it is a flow
/// specification for what is another's traffic.
fn unused(
    flows: &Flows,
    prefix: Prefix,
    info: &PeerInfo,
    attrs: &AttrSet,
    damped: bool,
) -> Option<Held> {
    if !flows.admits(prefix, info, attrs) {
        return Some(Held::Flow);
    }
    if info.options.signing.rejects(attrs) {
        return Some(Held::Bgpsec);
    }
    damped.then_some(Held::Damped)
}

/// Whether `update` announces or withdraws routes of `family`.
fn concerns(update: &DecodedUpdate, family: AddressFamily) -> bool {
    let m = &update.message;
    m.mp_reach.as_ref().is_some_and(|r| r.family == family)
        || m.mp_unreach.as_ref().is_some_and(|u| u.family == family)
}

/// The next hop of a route from `peer`: on a session between link-local
/// addresses its link-local one, if it has one, on the link of the session.
/// Its global address, if there is one too, need not be on a network of ours. On any other its
/// global one, or, where it has none, the link-local one on that link, if the neighbor is on
/// one. RFC 2545 §3 has a speaker advertise "the global IPv6 address of the next hop", and
/// nothing for who gets none.
///
/// NOTE(interop): BIRD takes it as well, and sends such next hops itself.
fn on_link(next_hop: NextHop, peer: &PeerInfo) -> Result<NextHop, Refused> {
    let Some(link_local) = next_hop.link_local() else {
        return Ok(next_hop);
    };
    let there = if scope::is_scoped(peer.addr) {
        peer.addr
    } else if next_hop.is_valid() {
        return Ok(next_hop);
    } else {
        // An address that is on no link of ours leads nowhere.
        peer.options.scope.ok_or(Refused::NextHop(next_hop))?.into()
    };
    let global = scope::on_link_of(link_local, there);
    if !scope::is_scoped(global.into()) {
        return Err(Refused::NextHop(next_hop));
    }
    Ok(NextHop::Ipv6 {
        global,
        link_local: None,
    })
}
