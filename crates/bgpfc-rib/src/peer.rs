//! What the RIB knows about a session.
//!
//! Implements: RFC 4760 §8 (families sent and taken); RFC 8654 §4 (message
//! size); RFC 8950 §4 (which next hops a peer takes); RFC 4271 §6.7 (the
//! per-family prefix limit), §6.3 a) (our own address is no next hop);
//! RFC 2918 §2 (whether the peer may be asked for its routes again);
//! RFC 7911 §5 (the families sent and taken with Path Identifiers, and how
//! many paths are sent); RFC 9234 §4 (our BGP Role on the session);
//! RFC 4724 §4, §4.2 (Graceful Restart on the session); RFC 7313 §4
//! (Enhanced Route Refresh on the session); RFC 4456 §6 (whether the peer is
//! a client of ours as a route reflector).

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use bgpfc_wire::as_path::PathRef;
use bgpfc_wire::community::Community;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::role::Role;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, RouterId};
use bgpfc_wire::update::PeerKind;

use crate::attr_set::AttrSet;
use crate::bgpsec::PathSigning;
use crate::edge::Edge;
use crate::flows::FlowValidation;
use crate::limits::{Counted, PrefixLimit};
use crate::local::LocalSource;
use crate::reflection::Reflector;
use crate::restart::Restart;
use crate::third_party::NextHopSelf;

/// How many paths of a prefix to send a peer with ADD-PATH (RFC 7911 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathLimit {
    /// The `n` best by the decision process, among those export policy
    /// accepts; `n` is at least one.
    Best(u32),
    /// Every path export policy accepts.
    All,
}

/// The session parameters the RIB needs: who the peer is, which families
/// it speaks, and how to encode UPDATEs for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    /// The peer's address, which identifies it.
    pub addr: IpAddr,
    /// Our address on the session: the next hop we advertise to external
    /// peers (RFC 4271 §5.1.3).
    pub local_addr: IpAddr,
    /// The peer's AS.
    pub remote_as: Asn,
    /// The peer's BGP Identifier (RFC 4271 §9.1.2.2 g).
    pub router_id: RouterId,
    /// Internal or external session.
    pub kind: PeerKind,
    /// Families negotiated with the peer, which both sides advertised
    /// (RFC 4760 §8): the ones whose routes it is sent.
    pub families: Vec<AddressFamily>,
    /// Families we advertised to the peer (RFC 4760 §8): it may send routes
    /// of these even when it did not advertise them itself (RFC 5492 §3).
    /// Routes of a family in neither list are ignored.
    pub receive_families: Vec<AddressFamily>,
    /// Both sides speak four-octet ASNs (RFC 6793 §3).
    pub four_octet_as: bool,
    /// Both sides accept 65535-octet messages (RFC 8654 §4).
    pub extended_messages: bool,
    /// The peer advertised the Route Refresh Capability (RFC 2918 §2), so
    /// it may be asked for its routes of a family it advertised again
    /// (§4): what [`Rib::reimport`](crate::Rib::reimport) needs for the
    /// families of the routes the Adj-RIB-In did not keep.
    pub route_refresh: bool,
    /// Families whose routes may go to this peer with an IPv6 next hop,
    /// because it advertised Extended Next Hop Encoding for them, and so
    /// did we (RFC 8950 §4): IPv4 unicast or nothing. Which next hops are
    /// taken from the peer is the decoder's business.
    pub extended_next_hop: Vec<AddressFamily>,
    /// The `MinRouteAdvertisementIntervalTimer` (RFC 4271 §9.2.1.1): the
    /// least time between two advertisements of a destination to this
    /// peer. Zero sends every change at once.
    /// [`default_interval`](crate::pacing::default_interval) gives the
    /// RFC 4271 §10 default.
    pub advertisement_interval: Duration,
    /// The upper bound on the routes of each listed family the peer may
    /// have in the Adj-RIB-In (RFC 4271 §6.7); exceeding it ends the
    /// session (see [`Output::PrefixLimitExceeded`](crate::Output)).
    /// Families not listed have none.
    pub prefix_limits: Vec<PrefixLimit>,
    /// The families the peer sends us routes of with a Path Identifier
    /// before each prefix, several paths for one (RFC 7911 §5). Within
    /// `receive_families`.
    pub add_path_receive: Vec<AddressFamily>,
    /// The families we send the peer routes of with Path Identifiers, and
    /// how many paths of a prefix (RFC 7911 §5). Within `families`. The
    /// routes of any other family go as before, one best path per prefix.
    pub add_path_send: Vec<(AddressFamily, PathLimit)>,
    /// The routes of the peer are damped when they flap (RFC 2439).
    pub damping: Option<crate::Damping>,
    /// The families for which the peer may send filters of what it wants (RFC
    /// 5291), each with the most entries it may have.
    pub filters: Vec<(AddressFamily, usize)>,
    /// Our BGP Role on the session, when one is configured and the session
    /// external (RFC 9234 §4): the session takes part in the Only to
    /// Customer procedures of §5 (see [`otc`](crate::otc)). `None` for a
    /// session with no Role, which leaves the attribute alone.
    pub role: Option<Role>,
    /// Graceful Restart (RFC 4724), when we advertised the capability to
    /// this peer: the End-of-RIB marker ends the initial update of each
    /// family (§4), and if the peer advertised it too its routes are kept
    /// as stale when the session ends (§4.2). `None` leaves the session as
    /// RFC 4271 has it.
    pub restart: Option<Restart>,
    /// Enhanced Route Refresh (RFC 7313), when both sides advertised the
    /// capability: a route refresh we make is bracketed by `BoRR` and `EoRR`
    /// (§4), and a peer's purges the routes it does not send again. `None`
    /// leaves ROUTE-REFRESH as RFC 2918 has it.
    pub enhanced_refresh: Option<EnhancedRefresh>,
    /// What we are to the peer as a route reflector (RFC 4456 §6), on an
    /// internal session of a router that is one; `None` on every session
    /// of a router that is not, and on external ones.
    pub reflector: Option<Reflector>,
    /// What the neighbor's block says that only the RIB acts on.
    pub options: SessionOptions,
}

/// Settings of a session that are neither negotiated nor in an OPEN. All
/// are off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionOptions {
    /// An AS of our own other than the one we are in, which the external
    /// neighbor knows us by (RFC 7705 §3).
    pub local_as: Option<LocalAs>,
    /// The neighbor is one IP hop away, and the next hops of its routes are
    /// held to that (RFC 4271 §6.3 b)).
    pub on_link_next_hops: bool,
    /// The first AS of the neighbor's paths need not be its own: it is a
    /// route server (RFC 7947 §2.2.2.2).
    pub any_first_as: bool,
    /// The neighbor is a client of ours, a route server (RFC 7947): it is sent
    /// the routes of the others as they are, and another where the best is
    /// kept from it.
    pub route_server: RouteServer,
    /// Our link-local address on the network we share with the neighbor,
    /// where we do. The RIB fills it in ([`crate::Rib::peer_up`]).
    pub link_local: Option<Ipv6Addr>,
    /// The address of the other kind on the interface that has [`PeerInfo::local_addr`]: that
    /// of IPv6, on a session over IPv4, and the other way round. The RIB fills it in.
    pub other_addr: Option<IpAddr>,
    /// Whether the neighbor may be told of others on the link to it.
    pub link: Link,
    /// `fe80::` on that link ([`bgpfc_wire::scope`]), where there is one: a next hop of the
    /// neighbor's that is link-local alone is there. The RIB fills it in.
    pub scope: Option<Ipv6Addr>,
    /// How it is sent a next hop that is link-local alone.
    pub link_local_format: LinkLocalFormat,
    /// The routes that it is told of us for all the same. A file in BIRD's language has that
    /// with its filters.
    pub next_hop_self: NextHopSelf,
    /// RFC 7311 §3.3, `AIGP_SESSION`: the Accumulated IGP Metric is taken
    /// from the neighbor and sent to it.
    pub aigp: bool,
    /// Whether it is in our segment routing domain.
    pub sr_domain: SrDomain,
    /// Whether its flow specifications are checked (RFC 8955 §6).
    pub flow_validation: FlowValidation,
    /// Who said that long-lived stale routes may be exchanged.
    pub long_lived: LongLived,
    /// Whether the routes go to and come from the neighbor as those of a VPN.
    pub edge: Edge,
    /// What it has to do with signed paths (RFC 8205).
    pub signing: PathSigning,
    /// How often our own AS may be in its paths, where it is not to be there (RFC 4271
    /// §9.1.2), as for one that reaches the rest of our AS through another.
    pub own_as: u8,
    /// What else goes over an external session than usual.
    pub passes: Passes,
    /// What of its routes counts in route selection.
    pub compares: Compares,
    /// What becomes of the routes that import policy rejects.
    pub rejected: Rejected,
    /// The next hop of the routes with labels, of VPNs and of EVPN that an external neighbor is
    /// sent.
    pub services: ServiceNextHop,
}

/// What an external neighbor has as the next hop of a route with a label, of a VPN or of EVPN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceNextHop {
    /// The one that it came with: we have no label of our own to give with our address.
    #[default]
    Kept,
    /// Our address, as with any other route, and the label that we have for it
    /// ([`crate::fec`]), or none (implicit null).
    Ours,
}

/// Whether a neighbor one hop away is told of a next hop on the link to it as that is, as BIRD
/// does. RFC 4271 §5.1.3 2): "the speaker can use an IP address of any adjacent router (known
/// from the received `NEXT_HOP` attribute) that the speaker itself uses for local route
/// calculation in the `NEXT_HOP` attribute, provided that peer X shares a common subnet with
/// this address."
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Link {
    /// It is told of us, and is far away for all that is known.
    #[default]
    Apart,
    /// It is told of us as well, and what is link-local on the link to it stays there: that
    /// is the interface, if it is on one.
    Near(Option<u32>),
    /// It is, where the interface is the same: that of its link, which the RIB fills in.
    Shared(Option<u32>),
}

impl Link {
    /// The interface, if it is shared.
    pub(crate) fn interface(self) -> Option<u32> {
        match self {
            Link::Apart | Link::Near(_) => None,
            Link::Shared(interface) => interface,
        }
    }

    /// The interface that the neighbor is on, whoever it may be told of.
    pub(crate) fn nearby(self) -> Option<u32> {
        match self {
            Link::Apart => None,
            Link::Near(interface) | Link::Shared(interface) => interface,
        }
    }
}

/// How a next hop without a global address goes into the field that has one in it (RFC 2545
/// §3), and maybe a link-local one after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkLocalFormat {
    /// In both places.
    ///
    /// NOTE(interop): FRR and BIRD take this (`interop/tests/unnumbered.rs`).
    #[default]
    Double,
    /// After `::`, as BIRD has it by itself.
    Native,
    /// Alone.
    Single,
}

/// What becomes of the routes of a neighbor that import policy rejects whatever they are
/// found to be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rejected {
    /// They are gone.
    #[default]
    Dropped,
    /// They are held, for people to look at.
    Held,
}

/// What an external neighbor is sent, or taken from it, that stays within an AS otherwise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Passes {
    /// `LOCAL_PREF` (RFC 4271 §5.1.5), as between ASes of one operator.
    pub local_pref: bool,
    /// The MED that a route was received with (RFC 4271 §5.1.4).
    pub med: bool,
    /// The routes whose communities say that they stay (RFC 1997).
    pub communities: Communities,
}

/// For whom the communities of the routes that a neighbor is sent are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Communities {
    /// For us, and those of a client of a route server for the other clients alone (RFC 7947
    /// §2.2.4).
    #[default]
    Usual,
    /// For us, whoever the neighbor is: what they say of a route is done.
    Heeded,
    /// For the neighbor alone.
    Passed,
}

/// Steps of route selection that the operator has go otherwise for the routes of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Compares {
    /// The length of the path does not count (RFC 4271 §9.1.2.2 a)).
    pub any_length: bool,
    /// Nor does the interior cost (e)), as if the next hop were on a connected network.
    pub any_cost: bool,
    /// It is this, whatever way there is to the next hop.
    pub cost: Option<u32>,
    /// MEDs count among the routes of all neighboring ASes (c)).
    pub all_meds: bool,
    /// What tells external routes apart that are alike through step e).
    pub among_equals: AmongEquals,
}

/// Which of two external routes of different neighbors is used that are alike but for the BGP
/// Identifier of who sent them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AmongEquals {
    /// That of the lowest one (RFC 4271 §9.1.2.2 f)).
    #[default]
    Lowest,
    /// The one that is used already (RFC 5004): fewer changes, but what is used depends on
    /// what came first.
    Older,
}

/// Whether a neighbor is in our segment routing domain, "a set of ASes that
/// belong to a single administrative entity" (RFC 9012 §11), and so may tell us
/// how to tunnel traffic, and be told.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SrDomain {
    /// It is not: neither the Tunnel Encapsulation nor the Prefix-SID attribute
    /// is taken from it or sent to it, nor any SR Policy.
    #[default]
    Outside,
    /// It is.
    Inside,
}

/// Whether we are a route server for the neighbor (RFC 7947).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteServer {
    /// We are not.
    #[default]
    No,
    /// The neighbor is a client of ours, which is sent the best of the routes that it may have.
    ForClient,
    /// It is, and is sent the best route or none: one that export keeps from it hides the others
    /// from it (RFC 7947 §2.3.1). NOTE(interop): as with BIRD without `secondary`.
    BestOnly,
}

impl SessionOptions {
    /// Whether the neighbor is a client of ours, a route server.
    #[must_use]
    pub fn is_client(&self) -> bool {
        self.route_server != RouteServer::No
    }

    /// Whether another route than the best may be chosen for it.
    #[must_use]
    pub fn chooses(&self) -> bool {
        self.route_server == RouteServer::ForClient
    }
}

/// Who advertised the Long-Lived Graceful Restart capability on a session
/// (RFC 9494 §3.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LongLived {
    /// The neighbor did: it may be sent routes with the `LLGR_STALE` community (§4.3).
    pub theirs: bool,
}

/// Whether RFC 9494 §4.3 is about a route with `attrs` that came from `from`: it has the
/// `LLGR_STALE` community, and so is the least preferred, goes only where the capability came
/// from, and keeps the community. Not one of our own, whose session cannot have ended.
///
/// NOTE(interop): §4.3 binds a speaker that has advertised the capability to the neighbor. BIRD
/// goes by the community alone, and so do we.
///
/// Time: O(log c), c the communities.
pub(crate) fn is_long_lived_stale(from: IpAddr, attrs: &AttrSet) -> bool {
    attrs.has_community(Community::LLGR_STALE) && LocalSource::of(from).is_none()
}

/// The ASes that we are in. Without a confederation both are the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ases {
    /// Our Member-AS Number, which our own Member-AS and the others of the
    /// confederation know us by (RFC 5065 §4).
    pub member: Asn,
    /// Our AS Confederation Identifier, "the "externally visible" AS number"
    /// (RFC 5065 §4).
    pub outside: Asn,
}

impl From<Asn> for Ases {
    fn from(asn: Asn) -> Ases {
        Ases {
            member: asn,
            outside: asn,
        }
    }
}

impl Ases {
    /// Whether a route with `path` has been here before. RFC 5065 §4: our
    /// Confederation Identifier anywhere, or our Member-AS Number in a
    /// confederation segment. Anywhere else the latter, a private number as a
    /// rule, is that of another network.
    pub(crate) fn are_in(self, path: PathRef<'_>) -> bool {
        path.contains(self.outside)
            || (self.member != self.outside
                && (path.segments().filter(|s| s.kind.is_confed()))
                    .any(|s| s.asns().any(|a| a == self.member)))
    }
}

/// The AS an external neighbor still knows us by while we move from one AS
/// to another (RFC 7705 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAs {
    /// "Local AS": what our OPEN names.
    pub asn: Asn,
    /// It is put in front of the `AS_PATH` of the neighbor's routes, unless
    /// "No Prepend Inbound" is on.
    pub prepend_inbound: bool,
    /// The routes we send have it instead of our AS ("Replace Old AS"),
    /// not in front of it.
    pub replace: bool,
}

/// Enhanced Route Refresh on a session (RFC 7313 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnhancedRefresh {
    /// The longest the routes a peer's refresh marked as stale wait for its
    /// `EoRR`: "an implementation MAY impose a locally configurable upper
    /// bound on how long it would retain any stale routes" (§4).
    pub stale_time: Duration,
    /// The peer advertised Graceful Restart: "A BGP speaker that has
    /// received the Graceful Restart Capability from its neighbor MUST
    /// ignore any `BoRR`s for an `<AFI, SAFI>` from the neighbor before the
    /// speaker receives the `EoR` for the given `<AFI, SAFI>`" (§4).
    pub peer_graceful_restart: bool,
}

impl PeerInfo {
    /// Whether it may have long-lived stale routes. RFC 9494 §4.3: "The route SHOULD NOT be
    /// advertised to any neighbor from which the Long-Lived Graceful Restart Capability has
    /// not been received".
    ///
    /// NOTE(interop): BIRD does not look where communities are not to be interpreted.
    pub(crate) fn takes_stale(&self) -> bool {
        self.options.long_lived.theirs || self.options.passes.communities == Communities::Passed
    }

    /// Whether a change of any route to a destination may change what the peer
    /// is sent of it, not only one of the best.
    pub(crate) fn by_destination(&self) -> bool {
        !self.add_path_send.is_empty() || self.options.chooses()
    }

    /// The AS that import puts in front of the path of the peer's routes
    /// (RFC 7705 §3.3).
    pub(crate) fn prepended_inbound(&self) -> Option<Asn> {
        (self.options.local_as)
            .filter(|l| l.prepend_inbound)
            .map(|l| l.asn)
    }

    /// The AS we are in, of `ours`, as the peer knows it: the one its session
    /// has with us (RFC 7705 §3.3, RFC 5065 §4).
    #[must_use]
    pub fn known_as(&self, ours: Ases) -> Asn {
        let own = match self.kind {
            PeerKind::External => ours.outside,
            PeerKind::Internal | PeerKind::Confederation => ours.member,
        };
        self.options.local_as.map_or(own, |l| l.asn)
    }

    /// The largest UPDATE we may send this peer (RFC 4271 §4.1, RFC 8654
    /// §4), header included.
    #[must_use]
    pub fn max_message_len(&self) -> usize {
        if self.extended_messages {
            65_535
        } else {
            4_096
        }
    }

    /// Whether `family` was negotiated: routes of it go to the peer.
    #[must_use]
    pub fn speaks(&self, family: AddressFamily) -> bool {
        self.families.contains(&family)
    }

    /// Whether routes of `family` are taken from the peer: we advertised
    /// it, or it was negotiated (RFC 4760 §8, RFC 5492 §3).
    #[must_use]
    pub fn receives(&self, family: AddressFamily) -> bool {
        self.receive_families.contains(&family) || self.speaks(family)
    }

    /// Whether the peer sends routes of `family` with Path Identifiers.
    #[must_use]
    pub fn receives_paths(&self, family: AddressFamily) -> bool {
        self.add_path_receive.contains(&family)
    }

    /// How many paths of a prefix of `family` to send the peer, if it is
    /// sent them with Path Identifiers at all (RFC 7911 §5).
    #[must_use]
    pub fn path_limit(&self, family: AddressFamily) -> Option<PathLimit> {
        self.add_path_send
            .iter()
            .find(|(f, _)| *f == family)
            .map(|(_, l)| *l)
    }

    /// The prefix limit for `family`, if there is one (RFC 4271 §6.7).
    #[must_use]
    pub fn prefix_limit(&self, family: AddressFamily) -> Option<u32> {
        self.limit(Counted::Accepted, family).map(|l| l.max)
    }

    /// The limit on the routes of `family` that `counted` counts, if there is
    /// one.
    #[must_use]
    pub fn limit(&self, counted: Counted, family: AddressFamily) -> Option<PrefixLimit> {
        (self.prefix_limits.iter())
            .find(|l| l.counted == counted && l.family == family)
            .copied()
    }

    /// Whether `next_hop` is our own address on this session, which RFC
    /// 4271 §6.3 a) makes semantically incorrect in a route received over
    /// it. What counts is where traffic would go: the global address of an
    /// IPv6 next hop (RFC 2545 §3). Compared in canonical form, so that an
    /// IPv4-mapped IPv6 next hop (RFC 4291 §2.5.5.2) holding our IPv4
    /// address is ours too.
    #[must_use]
    pub fn is_own_address(&self, next_hop: &NextHop) -> bool {
        let addr = match next_hop {
            NextHop::None => return false,
            NextHop::Ipv4(a) => IpAddr::V4(*a),
            NextHop::Ipv6 { global, .. } => IpAddr::V6(*global),
        };
        addr.to_canonical() == self.local_addr.to_canonical()
    }

    /// Our address as the next hop of the routes of `family` that this peer is sent: that of the
    /// session, or, where a route to IP prefixes of the other kind can have none such, the one
    /// of that kind on the same interface, if it has one.
    ///
    /// NOTE(interop): RFC 4271 §5.1.3 has "the IP address of the interface that the speaker uses
    /// to establish the BGP connection", and leaves open which; BIRD does the same.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn our_addr(&self, family: AddressFamily) -> IpAddr {
        let fits = |a: &IpAddr| a.to_canonical().is_ipv6() == (family.afi == Afi::Ipv6);
        if !family.is_unicast()
            || fits(&self.local_addr)
            || self.extended_next_hop.contains(&family)
        {
            return self.local_addr;
        }
        (self.options.other_addr.filter(fits)).unwrap_or(self.local_addr)
    }

    /// Whether a route of `family` may go to this peer with `next_hop`:
    /// an IPv6 next hop for IPv4 NLRI only where the peer advertised
    /// Extended Next Hop Encoding for the family (RFC 8950 §4).
    #[must_use]
    pub fn takes_next_hop(&self, family: AddressFamily, next_hop: &NextHop) -> bool {
        match next_hop {
            NextHop::Ipv6 { .. } if family.afi == Afi::Ipv4 => {
                self.extended_next_hop.contains(&family)
            }
            _ => true,
        }
    }
}
