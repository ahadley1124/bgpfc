//! Routes of our own (RFC 4271 §9.4): networks the operator has us
//! originate, and routes of the kernel's table redistributed into BGP. "A
//! BGP speaker that originates BGP routes assigns the degree of preference
//! (e.g., according to local configuration) to these routes by passing them
//! through the Decision Process".
//!
//! Each source of them ([`LocalSource`]) has a place in the Adj-RIBs-In as a
//! neighbor has, with an address no neighbor can have, so that import
//! policy, validation (RFC 8481 §4: "all routes in BGP coming from any
//! source") and route selection see them as they see any route. They differ
//! where they must: they win over any learned route
//! ([`Step::Originated`](crate::decision::Step)), are never held for their
//! validation state, have no next hop to resolve, and need no install, as
//! the kernel has them already or they are only announced.
//!
//! RFC 4271 §9.2.1.2: a prefix that was announced anew is announced anew
//! again only after `MinASOriginationInterval`, so that a flapping route of
//! ours does not flap everywhere. A withdrawal goes at once, as with the
//! advertisement interval ([`crate::pacing`]). Routes that an IGP has found
//! ([`LocalSource::Learned`]) are not held back: there are some only with a file in BIRD's
//! language, and there no route of our own is, as BIRD holds none back.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_rpki::{AspaState, RouteOrigin, RovState};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, flags};
use bgpfc_wire::community::{Community, LargeCommunity};
use bgpfc_wire::encap::Stack;
use bgpfc_wire::evpn;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::{AddressFamily, Afi, RouterId};
use bgpfc_wire::update::PeerKind;
use bgpfc_wire::vpn::Label;

use crate::aggregate::Aggregation;
use crate::attr_set::AttrSet;
use crate::attrs::{Forward, Marks, OriginSaid, PathAttrs, UnknownAttribute, sort_unique};
use crate::extra::Extra;
use crate::flows::FlowValidation;
use crate::multipath::Weighted;
use crate::nexthop::{Hop, KernelChange, KernelUpdate, LINK, OnLink, Via};
use crate::pacing::Jitter;
use crate::peer::{PeerInfo, SessionOptions};
use crate::store::Dest;
use crate::{Counts, Decide, Output, Part, Policies as _, Rib, Sink, merge_all, receive, withdraw};

/// `MinASOriginationInterval`, RFC 4271 §10: "The suggested default value".
pub const ORIGINATION_INTERVAL: Duration = Duration::from_secs(15);

/// Where a route of our own comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalSource {
    /// An `originate` statement.
    Originated,
    /// The kernel's table, by `redistribute`.
    Redistributed,
    /// An `aggregate` ([`crate::aggregate`]).
    Aggregated,
    /// Another protocol, which has found it ([`Rib::learn`]).
    Learned,
    /// The table of another RIB ([`crate::crossing`]).
    Crossed,
    /// A label of ours, which some route has ([`crate::fec`]).
    Labeled,
}

impl LocalSource {
    /// All of them.
    pub const ALL: [LocalSource; 6] = [
        LocalSource::Originated,
        LocalSource::Redistributed,
        LocalSource::Aggregated,
        LocalSource::Learned,
        LocalSource::Crossed,
        LocalSource::Labeled,
    ];

    /// The address that stands for it where a route names its neighbor: one
    /// of "this network", which no host has (RFC 1122 §3.2.1.3).
    #[must_use]
    pub const fn addr(self) -> IpAddr {
        IpAddr::V4(match self {
            LocalSource::Originated => Ipv4Addr::new(0, 0, 0, 1),
            LocalSource::Redistributed => Ipv4Addr::new(0, 0, 0, 2),
            LocalSource::Aggregated => Ipv4Addr::new(0, 0, 0, 3),
            LocalSource::Learned => Ipv4Addr::new(0, 0, 0, 4),
            LocalSource::Crossed => Ipv4Addr::new(0, 0, 0, 5),
            LocalSource::Labeled => Ipv4Addr::new(0, 0, 0, 6),
        })
    }

    /// The source `addr` stands for, if any.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn of(addr: IpAddr) -> Option<LocalSource> {
        // Asked of every route: no neighbor has an address of "this network".
        if !matches!(addr, IpAddr::V4(a) if a.octets()[0] == 0) {
            return None;
        }
        LocalSource::ALL.into_iter().find(|s| s.addr() == addr)
    }

    /// The name used in logs and control output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            LocalSource::Originated => "originated",
            LocalSource::Redistributed => "redistributed",
            LocalSource::Aggregated => "aggregated",
            LocalSource::Learned => "learned",
            LocalSource::Crossed => "crossed",
            LocalSource::Labeled => "labeled",
        }
    }
}

/// A network we originate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Network {
    /// Only while the kernel has a route to it, or to a network that covers
    /// it; else always.
    pub if_route: bool,
    /// The traffic to it that no more specific route takes is dropped here,
    /// as RFC 4632 §5.1 asks of whoever announces an aggregate.
    pub discard: bool,
    /// Where the traffic to it goes instead.
    pub way: Option<Way>,
    /// Its COMMUNITIES.
    pub communities: Vec<Community>,
    /// Its `LARGE_COMMUNITY`.
    pub large_communities: Vec<LargeCommunity>,
    /// Its BGP Prefix-SID attribute (RFC 8669 §5.1).
    pub prefix_sid: Option<Vec<u8>>,
    /// Which of the configuration's sources it is of ([`Extra::source`]).
    pub source: Option<u16>,
}

/// Where the traffic to a network of ours goes, if not where the kernel's routes say or nowhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    /// To this address, while it is on a network that we are on.
    Gateway(IpAddr),
    /// To this address, by whatever way there is.
    Recursive(IpAddr),
    /// To the link of the interface of this name.
    Link(String),
    /// To this router on that interface.
    At {
        /// Its address.
        router: IpAddr,
        /// The name of the interface.
        interface: String,
        /// Whether it is there without a network of ours that says so.
        onlink: bool,
    },
    /// Nowhere, in one of the ways of [`Hop::DROPS`].
    Drop(Hop),
    /// This way, with these labels on what goes there.
    Labeled(Box<Way>, Stack),
    /// These ways, which share the traffic by the numbers, those of them that there are now.
    Several(Vec<(Way, u16)>),
    /// This way, while the interface has a carrier.
    Lit(Box<Way>),
    /// This way, while the router answers ([`KernelChange::Alive`]).
    Alive(Box<Way>),
}

/// A route that another protocol has found, for [`Rib::learn`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Learned {
    /// Where it goes: each with the neighbor, if it is to none of our own networks, the number
    /// of the interface, and its weight ([`Weighted::weight`]). Without any, nowhere: packets for
    /// it are not to go by a shorter prefix.
    pub ways: Vec<(Option<IpAddr>, u32, u16)>,
    /// What it costs, for the next hops that resolve through it.
    pub cost: u32,
    /// What it is compared by with routes of the same kind ([`Extra::rank`]).
    pub rank: u32,
    /// What policy knows of it ([`Extra::own`]).
    pub own: Vec<(u32, Box<[u8]>)>,
}

impl Way {
    /// What stands for it as a next hop, if it can be used now, which `goes` tells of what is
    /// about an interface.
    fn next_hop(
        &self,
        on_link: impl Fn(IpAddr) -> bool + Copy,
        goes: impl Fn(&Way) -> bool + Copy,
    ) -> Option<IpAddr> {
        match self {
            Way::Gateway(a) => (on_link(*a) || scope::is_scoped(*a)).then_some(*a),
            Way::At { router, .. } => goes(self).then_some(*router),
            Way::Recursive(a) => Some(*a),
            Way::Link(name) => (scope::scoped(LINK, name).map(IpAddr::V6)).filter(|_| goes(self)),
            Way::Drop(hop) => Some(hop.gateway),
            Way::Labeled(way, _) => way.next_hop(on_link, goes),
            Way::Several(all) => all.iter().find_map(|(way, _)| way.next_hop(on_link, goes)),
            Way::Lit(way) | Way::Alive(way) => way.next_hop(on_link, goes).filter(|_| goes(self)),
        }
    }

    /// The routers that it says are on networks of ours, but for those of a way that `goes` says
    /// is not there.
    pub(crate) fn gateways(&self, goes: impl Fn(&Way) -> bool + Copy) -> Vec<IpAddr> {
        match self {
            Way::Gateway(a) => vec![*a],
            Way::Lit(_) | Way::Alive(_) if !goes(self) => Vec::new(),
            Way::Labeled(way, _) | Way::Lit(way) | Way::Alive(way) => way.gateways(goes),
            Way::Several(all) => all.iter().flat_map(|(way, _)| way.gateways(goes)).collect(),
            Way::Recursive(_) | Way::Link(_) | Way::At { .. } | Way::Drop(_) => Vec::new(),
        }
    }

    /// The router that it goes to on an interface that it says.
    pub(crate) fn router(&self) -> Option<IpAddr> {
        match self {
            Way::At { router, .. } => Some(*router),
            _ => None,
        }
    }

    /// The ways in it that say themselves which interface the router is on.
    pub(crate) fn placed(&self) -> Vec<&Way> {
        match self {
            Way::At { .. } => vec![self],
            Way::Labeled(way, _) | Way::Lit(way) | Way::Alive(way) => way.placed(),
            Way::Several(all) => all.iter().flat_map(|(way, _)| way.placed()).collect(),
            Way::Gateway(_) | Way::Recursive(_) | Way::Link(_) | Way::Drop(_) => Vec::new(),
        }
    }

    /// Its labels, each as an NLRI has them.
    fn labels(&self) -> Box<[u8]> {
        match self {
            Way::Labeled(_, labels) => labels.iter().flat_map(Label::octets).collect(),
            Way::Lit(way) | Way::Alive(way) => way.labels(),
            _ => Box::default(),
        }
    }
}

/// What policy is told of the kernel's routes that are redistributed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnMarks {
    /// The number that their `rtm_protocol` goes by in [`Extra::own`], if it is to be there.
    pub protocol: Option<u32>,
    /// The same of their metric.
    pub metric: Option<u32>,
    /// Which of the configuration's sources those of a family and an `rtm_protocol` are of.
    pub sources: Vec<(Afi, u8, u16)>,
}

/// What we announce of our own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origination {
    /// The networks to originate.
    pub networks: BTreeMap<Prefix, Network>,
    /// Those that are no IP prefixes, by the family and the octets that name them
    /// ([`bgpfc_wire::nlri::Nlri::key`]).
    pub objects: Vec<(AddressFamily, Box<[u8]>, Network)>,
    /// More routes to some of them, numbered from 1, for route selection to choose among. What
    /// next hops there resolve through is the one in `networks`.
    pub further: BTreeMap<(Prefix, u32), Network>,
    /// The `rtm_protocol`s of the kernel routes to redistribute.
    pub protocols: Vec<u8>,
    /// The prefixes to aggregate.
    pub aggregates: BTreeMap<Prefix, Aggregation>,
    /// What else policy is told of the redistributed routes.
    pub marks: OwnMarks,
}

/// A prefix announced or changed less than an interval ago.
#[derive(Clone, Copy, Debug)]
struct Recent {
    /// When it may change again.
    until: Instant,
    /// It is to be looked at then: it changed meanwhile.
    pending: bool,
}

/// Our own routes, as they are to be.
#[derive(Debug, Default)]
pub(crate) struct Locals {
    config: Origination,
    recent: BTreeMap<(LocalSource, Prefix, u32), Recent>,
    jitter: Jitter,
    /// What other protocols have found, each by its number ([`Extra::source`]).
    learned: BTreeMap<(Prefix, u16), Learned>,
    /// The routers that it leads to, each with the interface and how many routes go there.
    routers: BTreeMap<IpAddr, (u32, usize)>,
}

impl Locals {
    pub(crate) fn set_jitter_seed(&mut self, seed: u64) {
        self.jitter = Jitter::new(seed);
    }

    /// What other protocols have found for `prefix`, each with its number.
    ///
    /// Time: O(log n + k), n of them, k those to `prefix`.
    fn found(&self, prefix: Prefix) -> impl Iterator<Item = (u16, &Learned)> {
        let its = self.learned.range((prefix, 0)..=(prefix, u16::MAX));
        its.map(|((_, source), route)| (*source, route))
    }

    /// Have the protocol `source` have `route` for `prefix`, or none; the routers that it leads
    /// to, or no longer, are put into `moved`. A link-local address says by itself where it is.
    ///
    /// Time: O(log n), n of them.
    fn learn(&mut self, key: (Prefix, u16), route: Option<Learned>, moved: &mut BTreeSet<IpAddr>) {
        let is_link_local = |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
        let to = |l: &Learned| -> Vec<(IpAddr, u32)> {
            let all = l.ways.iter().filter_map(|(a, oif, _)| Some(((*a)?, *oif)));
            all.filter(|(a, _)| !is_link_local(a)).collect()
        };
        for (router, oif) in route.iter().flat_map(to) {
            let known = self.routers.entry(router).or_insert((oif, 0));
            if known.0 != oif || known.1 == 0 {
                moved.insert(router);
            }
            *known = (oif, known.1 + 1);
        }
        let old = match route {
            Some(route) => self.learned.insert(key, route),
            None => self.learned.remove(&key),
        };
        for (router, _) in old.iter().flat_map(to) {
            if let Some(known) = self.routers.get_mut(&router) {
                known.1 -= 1;
                if known.1 == 0 {
                    self.routers.remove(&router);
                    moved.insert(router);
                }
            }
        }
    }

    /// The destinations of ours that are no IP prefixes.
    ///
    /// Time: O(n), n our networks.
    pub(crate) fn objects(&self) -> HashSet<Prefix> {
        let all = self.config.networks.keys().copied();
        all.filter(Prefix::is_object).collect()
    }

    /// When a prefix that had to wait may be announced.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        (self.recent.values())
            .filter(|r| r.pending)
            .map(|r| r.until)
            .min()
    }
}

/// Whether `a` is an address beyond one link.
fn is_global(a: &IpAddr) -> bool {
    match a {
        IpAddr::V4(_) => true,
        IpAddr::V6(a) => !a.is_unicast_link_local() && !scope::is_scoped((*a).into()),
    }
}

/// Whether a kernel route to `prefix` is one to tell others of: not one that
/// has a meaning on its own link or host alone (RFC 4291 §2.5.6, §2.7, §2.5.3;
/// RFC 1122 §3.2.1.3).
fn global(prefix: Prefix) -> bool {
    match prefix.addr() {
        IpAddr::V4(a) => !(a.is_loopback() || a.is_multicast() || a.octets()[0] == 0),
        IpAddr::V6(a) => !(a.is_unicast_link_local() || a.is_multicast() || a.is_loopback()),
    }
}

/// The attributes a route of our own starts with (RFC 4271 §5.1.2: "When a
/// BGP speaker originates a route", its `AS_PATH` is empty, and each
/// neighbor is sent the one §5.1.2 asks for).
pub(crate) fn attributes(prefix: Prefix, origin: Origin, forward: Forward) -> PathAttrs {
    PathAttrs {
        signed: None,
        partial: bgpfc_wire::attribute::Partial::NONE,
        extra: None,
        aigp: None,
        nlri_rest: Box::default(),
        origin,
        as_path: AsPath::empty(),
        // None, as others write it: FRR and BIRD in what they dump and send
        // to monitoring stations.
        next_hop: match prefix {
            Prefix::V4 { .. } => NextHop::Ipv4(Ipv4Addr::UNSPECIFIED),
            Prefix::V6 { .. } => NextHop::Ipv6 {
                global: Ipv6Addr::UNSPECIFIED,
                link_local: None,
            },
            Prefix::Object(_) => NextHop::None,
        },
        med: None,
        marks: Marks {
            forward,
            origin: OriginSaid::Nobody,
            ..Marks::default()
        },
        local_pref: None,
        atomic_aggregate: false,
        aggregator: None,
        communities: Box::default(),
        ext_communities: Box::default(),
        large_communities: Box::default(),
        otc: None,
        reflection: None,
        unknown: Box::default(),
    }
}

pub(crate) fn next_hop(to: IpAddr) -> NextHop {
    match to {
        IpAddr::V4(a) => NextHop::Ipv4(a),
        IpAddr::V6(global) => NextHop::Ipv6 {
            global,
            link_local: None,
        },
    }
}

/// The preference of the networks of interfaces that BIRD has by default.
const OF_DIRECT: u32 = 240;

/// A route of our own to announce, or to withdraw, with its number among those of the source to
/// the destination.
type OwnChange = (LocalSource, Prefix, u32, Option<PathAttrs>);

impl Origination {
    /// What route `n` to `prefix` is to be.
    fn network(&self, prefix: Prefix, n: u32) -> Option<&Network> {
        match n {
            0 => self.networks.get(&prefix),
            n => self.further.get(&(prefix, n)),
        }
    }
}

impl Rib {
    /// Announce what `config` says of our own from now on.
    ///
    /// To be called after a change of policy as well: each of our routes is
    /// judged again.
    pub fn set_origination(&mut self, config: Origination, now: Instant, out: &mut impl Sink) {
        let mut config = config;
        for (family, key, network) in std::mem::take(&mut config.objects) {
            let to = self.s.cx.names.number_of(family, key);
            if let Some(first) = config.networks.insert(to, network) {
                let mut its = config.further.range((to, 0)..=(to, u32::MAX));
                let last = its.next_back().map_or(0, |(k, _)| k.1);
                config.further.insert((to, last + 1), first);
            }
        }
        let ways = (config.networks.iter())
            .filter(|(p, _)| !p.is_object())
            .filter_map(|(p, n)| Some((*p, n.way.clone()?)));
        let shifts = self.s.nexthops.set_ways(ways.collect());
        let old = std::mem::replace(&mut self.locals.config, config);
        self.next_hops_moved(&shifts, now, out);
        self.leave_dark_networks(now, out);
        let networks = old.networks.into_keys();
        let networks = networks.chain(self.locals.config.networks.keys().copied());
        let networks: BTreeSet<Prefix> = networks.collect();
        let networks = networks.into_iter().collect();
        let routes = self.redistributable();
        let learned = self.locals.learned.keys().map(|(p, _)| *p).collect();
        let changes = [
            self.due(LocalSource::Originated, networks, true, now),
            self.due(LocalSource::Redistributed, routes, true, now),
            self.due(LocalSource::Learned, learned, true, now),
        ];
        self.apply_own(changes.concat(), now, out);
        let aggregates = self.locals.config.aggregates.clone();
        self.set_aggregates(&aggregates, now, out);
    }

    /// Take these routes of the protocol with the number `source` ([`Extra::source`]) as ours,
    /// or withdraw them. The next hops of others may resolve through them.
    ///
    /// Time: O(n log m), n of them, m all that were learned, and what the next hops that move
    /// take.
    pub fn learn(
        &mut self,
        source: u16,
        routes: Vec<(Prefix, Option<Learned>)>,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let mut prefixes = Vec::with_capacity(routes.len());
        let mut moved = BTreeSet::new();
        for (prefix, route) in routes {
            self.locals.learn((prefix, source), route, &mut moved);
            prefixes.push(prefix);
        }
        self.routers_changed(moved, now, out);
        self.learned_changed(prefixes, false, now, out);
    }

    /// Have the protocols from which routes were learned go by other numbers: each of `moved` by
    /// the second from now on. What was learned from any other is withdrawn. All go through
    /// import policy again, as after a change of it.
    ///
    /// Time: O(n log n), n all that was learned.
    pub fn learn_from(&mut self, moved: &[(u16, u16)], now: Instant, out: &mut impl Sink) {
        let known = std::mem::take(&mut self.locals.learned);
        let mut prefixes: Vec<Prefix> = known.keys().map(|(p, _)| *p).collect();
        prefixes.dedup();
        let before = std::mem::take(&mut self.locals.routers);
        let mut others: BTreeSet<IpAddr> = before.into_keys().collect();
        for ((prefix, source), route) in known {
            if let Some((_, now)) = moved.iter().find(|m| m.0 == source) {
                self.locals.learn((prefix, *now), Some(route), &mut others);
            }
        }
        self.routers_changed(others, now, out);
        self.learned_changed(prefixes, true, now, out);
    }

    /// Other routes than before lead to `routers`, or none.
    fn routers_changed(&mut self, routers: BTreeSet<IpAddr>, now: Instant, out: &mut impl Sink) {
        if routers.is_empty() {
            return;
        }
        let known = &self.locals.routers;
        let there = |r| known.get(&r).map(|(oif, _)| *oif);
        let all = routers.into_iter().map(|r| (r, there(r))).collect();
        let shifts = self.s.nexthops.set_routers(all);
        self.next_hops_moved(&shifts, now, out);
    }

    fn learned_changed(
        &mut self,
        prefixes: Vec<Prefix>,
        judge: bool,
        now: Instant,
        out: &mut impl Sink,
    ) {
        if prefixes.is_empty() {
            return;
        }
        let ways = prefixes.iter().map(|p| {
            // One that policy leaves out leads nowhere either.
            let let_in = self.locals.found(*p).filter_map(|(source, l)| {
                let (preference, rank) = self.learned_preference(*p, source)?;
                Some((preference, Reverse((rank, source)), l))
            });
            let best = let_in.max_by_key(|l| (l.0, l.1));
            let preference = best.as_ref().map(|b| b.0);
            let first = best.map(|(.., l)| (l.ways.first(), l.cost));
            let hop = |(gateway, oif, _)| self.s.nexthops.learned_hop(gateway, oif);
            // A network of ours that is a route by itself goes before it, unless policy prefers
            // the other: next hops on that network are reached there, and cost nothing.
            let is_preferred = preference.is_some_and(|p| p > OF_DIRECT);
            let first = first.filter(|_| is_preferred || self.direct(*p).is_none());
            (*p, first.map(|(way, cost)| (way.map(|w| hop(*w)), cost)))
        });
        let shifts = self.s.nexthops.set_learned(ways.collect());
        self.next_hops_moved(&shifts, now, out);
        let changes = self.due(LocalSource::Learned, prefixes, judge, now);
        self.apply_own(changes, now, out);
    }

    /// The preference that import policy gives what the protocol `source` has found for `prefix`,
    /// if it lets it in, 0 if it gives none; and the rank.
    ///
    /// Time: O(log n), n of them, and what policy takes.
    fn learned_preference(&self, prefix: Prefix, source: u16) -> Option<(u32, u32)> {
        let info = self.own_info(LocalSource::Learned);
        let attrs = self.learned(prefix, source)?.pack();
        let policies = &self.s.cx.policies;
        let found = policies.import(&info, prefix.family(), prefix, &attrs, RovState::Disabled);
        let of = |e: Option<&Extra>| e.map(|e| (e.preference.unwrap_or(0), e.rank));
        let given = match found.verdict {
            crate::Verdict::Reject => return None,
            crate::Verdict::Accept => of(attrs.extra()),
            crate::Verdict::Modified(a) => of(a.extra.as_deref()),
        };
        Some(given.unwrap_or_default())
    }

    /// The route to `prefix` that the protocol `source` has found.
    fn learned(&self, prefix: Prefix, source: u16) -> Option<PathAttrs> {
        let route = self.locals.learned.get(&(prefix, source))?;
        let hop = |(gateway, oif, weight): &(Option<IpAddr>, u32, u16)| Weighted {
            hop: self.s.nexthops.learned_hop(*gateway, *oif),
            weight: *weight,
        };
        let mut hops: Vec<Weighted> = route.ways.iter().map(hop).collect();
        // NOTE(interop): the greatest weight first, as BIRD has them.
        hops.sort_unstable_by_key(|w| (Reverse(w.weight), w.hop));
        hops.dedup_by_key(|w| w.hop);
        let (forward, first) = match hops.first() {
            Some(first) => (Forward::NextHop, first.hop.gateway),
            None => (Forward::Discard, Hop::UNREACHABLE.gateway),
        };
        let mut attrs = attributes(prefix, Origin::Igp, forward);
        attrs.next_hop = next_hop(first);
        attrs.extra = Some(Box::new(Extra {
            source: Some(source),
            rank: route.rank,
            hops: (hops.len() > 1).then(|| hops.into()),
            own: route.own.clone(),
            ..Extra::default()
        }));
        Some(attrs)
    }

    /// Every route of our own, each with its destination, and whether it is the best there.
    ///
    /// Time: O(n log m), n our own and the kernel's routes, m those of the table.
    pub fn own_routes(&self) -> impl Iterator<Item = (Prefix, crate::RouteRef<'_>, bool)> {
        let c = &self.locals.config;
        let mut prefixes = if c.protocols.is_empty() {
            Vec::new()
        } else {
            self.s.nexthops.kernel_prefixes().collect()
        };
        // Nothing else says what has crossed, or what labels there are.
        let from = [LocalSource::Crossed, LocalSource::Labeled].map(|s| self.s.id(s.addr()));
        for (family, table) in self.tables.iter() {
            let is_its = |d: Dest<'_>| {
                let ids = from.iter().flatten();
                ids.copied().any(|id| d.position_of_peer(id).is_some())
            };
            if self.s.crossings.has(family) || !family.is_unicast() {
                let its = table.iter().filter(|(_, d)| is_its(*d));
                prefixes.extend(its.map(|(p, _)| p));
            }
        }
        prefixes.extend(self.s.nexthops.networks().map(|(n, _)| n.prefix));
        prefixes.extend(c.networks.keys().chain(c.aggregates.keys()));
        prefixes.extend(self.locals.learned.keys().map(|(p, _)| *p));
        prefixes.sort_unstable();
        prefixes.dedup();
        prefixes.into_iter().flat_map(|prefix| {
            let family = self.s.cx.names.family(prefix);
            let all = self.routes(family, prefix).into_iter().enumerate();
            let own = all.filter(|(_, r)| LocalSource::of(r.peer).is_some());
            own.map(move |(i, r)| (prefix, r, i == 0 && r.held.is_none()))
        })
    }

    /// The prefixes that are redistributed, or may be.
    fn redistributable(&self) -> Vec<Prefix> {
        let mut prefixes = self.redistributed();
        if !self.locals.config.protocols.is_empty() {
            prefixes.extend(self.s.nexthops.kernel_prefixes());
        }
        if self.locals.config.marks.protocol.is_some() {
            prefixes.extend(self.s.nexthops.networks().map(|(n, _)| n.prefix));
        }
        prefixes.sort_unstable();
        prefixes.dedup();
        prefixes
    }

    /// The prefixes that are redistributed now.
    fn redistributed(&self) -> Vec<Prefix> {
        let Some(id) = self.s.id(LocalSource::Redistributed.addr()) else {
            return Vec::new();
        };
        (self.tables.iter())
            .flat_map(|(_, table)| table.iter())
            .filter(|(_, dest)| dest.position_of_peer(id).is_some())
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// The prefixes that `update` may have us announce or withdraw, to be
    /// asked before it is applied and handed to [`Rib::follow_kernel`] after
    /// it; `None` for all of them.
    pub(crate) fn followed(update: &KernelUpdate) -> Option<Vec<Prefix>> {
        match update {
            KernelUpdate::Table { .. } => None,
            KernelUpdate::Changes(changes) => {
                // An interface or an address may be about any.
                let is_other = |c: &KernelChange| {
                    matches!(
                        c,
                        KernelChange::Networks(_)
                            | KernelChange::Link { .. }
                            | KernelChange::Faults(_)
                    )
                };
                if changes.iter().any(is_other) {
                    return None;
                }
                let prefixes = changes.iter().filter_map(|c| match c {
                    KernelChange::Route(r) => Some(r.prefix),
                    KernelChange::Gone { prefix, .. } => Some(*prefix),
                    _ => None,
                });
                Some(prefixes.collect())
            }
        }
    }

    /// Have no next hop be on a network whose interface has no carrier, if policy takes it with
    /// one alone ([`crate::Policies::direct`]).
    ///
    /// Time: O(n), n the networks on such interfaces, and what the next hops that move take.
    pub(crate) fn leave_dark_networks(&mut self, now: Instant, out: &mut impl Sink) {
        let policies = &self.s.cx.policies;
        let has = |n: &OnLink, name: &str, is_lit| policies.direct(n.prefix, n.addr, name, is_lit);
        let is_gone = |(n, name): &(OnLink, &str)| {
            has(n, name, true).is_some() && has(n, name, false).is_none()
        };
        let gone = self.s.nexthops.dark_networks().filter(is_gone);
        let gone = gone.map(|(n, _)| (n.prefix, n.index)).collect();
        let shifts = self.s.nexthops.set_unlit(gone);
        self.next_hops_moved(&shifts, now, out);
    }

    /// Announce and withdraw what a change of the kernel's routes to
    /// `prefixes`, or of its whole table, asks for.
    pub(crate) fn follow_kernel(
        &mut self,
        prefixes: Option<Vec<Prefix>>,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let config = &self.locals.config;
        let networks: Vec<Prefix> = (config.networks.iter())
            .filter(|(p, n)| {
                let covered = |by: &Prefix| by.contains(p);
                n.way.is_some()
                    || config.further.contains_key(&(**p, 1))
                    || n.if_route && prefixes.as_ref().is_none_or(|c| c.iter().any(covered))
            })
            .map(|(p, _)| *p)
            .collect();
        let mut changes = self.due(LocalSource::Originated, networks, false, now);
        if !self.locals.config.protocols.is_empty() || self.locals.config.marks.protocol.is_some() {
            let prefixes = prefixes.unwrap_or_else(|| self.redistributable());
            changes.extend(self.due(LocalSource::Redistributed, prefixes, false, now));
        }
        self.apply_own(changes, now, out);
    }

    /// Announce what had to wait and may go out by `now`.
    pub(crate) fn flush_locals(&mut self, now: Instant, out: &mut impl Sink) {
        let mut changes = Vec::new();
        for source in LocalSource::ALL {
            let due = (self.locals.recent.iter())
                .filter(|((s, ..), r)| *s == source && r.pending && r.until <= now)
                .map(|((_, p, _), _)| *p);
            if source == LocalSource::Aggregated {
                let due = due.collect();
                self.apply_own(std::mem::take(&mut changes), now, out);
                self.settle(due, now, out);
                continue;
            }
            let due = due.collect();
            changes.extend(self.due(source, due, false, now));
        }
        self.apply_own(changes, now, out);
    }

    /// What we announce of `prefix` from `source` as things stand, as its route with the number
    /// `path`.
    fn wanted(&self, source: LocalSource, prefix: Prefix, path: u32) -> Option<PathAttrs> {
        match source {
            LocalSource::Originated => {
                let n = self.locals.config.network(prefix, path)?;
                if n.if_route && !self.s.nexthops.kernel_covers(prefix) {
                    return None;
                }
                let forward = match n.way {
                    Some(Way::Drop(_)) => Forward::Discard,
                    Some(_) => Forward::NextHop,
                    None if n.discard => Forward::Discard,
                    None if prefix.is_object() => Forward::Nowhere,
                    None => Forward::Kernel,
                };
                // RFC 4271 §5.1.1: interior to the originating AS.
                let mut attrs = attributes(prefix, Origin::Igp, forward);
                let name = self.s.cx.names.key(prefix);
                let evpn = name.filter(|(family, _)| *family == AddressFamily::EVPN);
                if let Some(way) = &n.way {
                    // The router of an Ethernet VPN may be this one.
                    let is_ours = |a: IpAddr| {
                        let mut networks = self.s.nexthops.networks();
                        evpn.is_some() && networks.any(|(net, _)| net.prefix.covers(a))
                    };
                    let on_link = |a| self.s.nexthops.interface(a).is_some() || is_ours(a);
                    let goes = |way: &Way| self.s.nexthops.goes(way);
                    attrs.next_hop = next_hop(way.next_hop(on_link, goes)?);
                    attrs.nlri_rest = way.labels();
                }
                if let Some((_, key)) = evpn.filter(|_| forward == Forward::NextHop) {
                    attrs.marks.forward = Forward::Overlay;
                    let label = attrs.nlri_rest.first_chunk::<3>();
                    let label = label.map_or(Label::IMPLICIT_NULL, |l| Label::from_octets(*l));
                    attrs.nlri_rest = evpn::with_label(key, &[], label.to_u32());
                }
                attrs.communities = n.communities.clone().into();
                sort_unique(&mut attrs.communities);
                attrs.large_communities = n.large_communities.clone().into();
                let sid = n.prefix_sid.clone().map(|value| UnknownAttribute {
                    flags: flags::OPTIONAL | flags::TRANSITIVE,
                    code: tunnel::PREFIX_SID,
                    value,
                });
                let hops = n.way.as_ref().and_then(|way| self.s.nexthops.hops_of(way));
                attrs.extra = (n.source.is_some() || hops.is_some()).then(|| {
                    Box::new(Extra {
                        source: n.source,
                        hops,
                        ..Extra::default()
                    })
                });
                attrs.unknown = sid.into_iter().collect();
                attrs.normalise();
                Some(attrs)
            }
            LocalSource::Aggregated => self.aggregated(prefix),
            // Each protocol has a number, which is that of its route.
            LocalSource::Learned => self.learned(prefix, u16::try_from(path).ok()?),
            // These are told what they are, and not asked.
            LocalSource::Crossed | LocalSource::Labeled => None,
            LocalSource::Redistributed if path != self.path_of_kernel() => self.direct(prefix),
            LocalSource::Redistributed => self.of_kernel(prefix),
        }
    }

    /// What we announce of `prefix` for the route that the kernel has to it, if it is one to
    /// redistribute.
    ///
    /// Time: O(log n), n the kernel's routes.
    fn of_kernel(&self, prefix: Prefix) -> Option<PathAttrs> {
        let route = self.s.nexthops.kernel_route(prefix)?;
        let (metric, protocol) = (route.metric, route.protocol);
        // One in BIRD's language says itself whether a default route is among them.
        let is_default = prefix.prefix_len() == 0;
        let may_be = if is_default {
            self.locals.config.marks.protocol.is_some()
        } else {
            global(prefix)
        };
        if !self.locals.config.protocols.contains(&protocol) || !may_be {
            return None;
        }
        // RFC 4271 §5.1.1: "learned by some other means".
        // NOTE(interop): BIRD has all of its own be IGP.
        let origin = if self.locals.config.marks.protocol.is_some() {
            Origin::Igp
        } else {
            Origin::Incomplete
        };
        let mut attrs = attributes(prefix, origin, Forward::Kernel);
        // NOTE(interop): the metric is the MED, as FRR has it. It
        // is ours, so RFC 4271 §5.1.4 does not keep it from other
        // ASes; policy may drop it.
        attrs.med = Some(metric);
        attrs.marks.med = true;
        // Who has the route, for those who may be told of that router. RFC 2545 §3: by
        // a global address.
        if let Via::Unicast { gateway, .. } = route.via
            && let Some(gateway) = gateway.filter(is_global)
            && !route.is_shared
        {
            attrs.next_hop = next_hop(gateway);
        }
        let marks = &self.locals.config.marks;
        let of = (prefix.family().afi, protocol);
        let source = marks.sources.iter().find(|s| (s.0, s.1) == of);
        if let Some(number) = marks.protocol {
            // It says so itself where policy may ask.
            (attrs.med, attrs.marks.med) = (None, false);
            let mut extra = Extra {
                source: source.map(|s| s.2),
                ..Extra::default()
            };
            let value = u32::from(protocol).to_be_bytes();
            extra.set(number, Some(value.into()));
            if let Some(number) = marks.metric {
                extra.set(number, Some(metric.to_be_bytes().into()));
            }
            attrs.extra = Some(Box::new(extra));
        }
        Some(attrs)
    }

    /// What we announce of `prefix` for the address that an interface has in it, if policy says
    /// so.
    ///
    /// Time: O(i log n), i the interfaces with an address there, n those of all.
    fn direct(&self, prefix: Prefix) -> Option<PathAttrs> {
        self.locals.config.marks.protocol?;
        if !global(prefix) {
            return None;
        }
        let mut there = self.s.nexthops.networks_of(prefix);
        let policies = &self.s.cx.policies;
        let (source, link) = there.find_map(|(n, name)| {
            let is_lit = self.s.nexthops.is_lit(n.index);
            let source = policies.direct(prefix, n.addr, name, is_lit)?;
            Some((source, scope::scoped(LINK, name)?))
        })?;
        // To the link, as BIRD has the kernel have it once more if its filter says so: another
        // table of the kernel's has none of these.
        let mut attrs = attributes(prefix, Origin::Igp, Forward::NextHop);
        attrs.next_hop = next_hop(IpAddr::V6(link));
        attrs.extra = Some(Box::new(Extra {
            source: Some(source),
            ..Extra::default()
        }));
        Some(attrs)
    }

    /// The number of the route that the kernel has to a prefix, among those that are redistributed:
    /// the first is that of an interface, where policy is told which is which.
    fn path_of_kernel(&self) -> u32 {
        u32::from(self.locals.config.marks.protocol.is_some())
    }

    /// What brings our routes to `prefixes` from `source` up to date and may
    /// go out by `now`; with `judge`, those that stay as they are as well, to
    /// go through import policy again.
    pub(crate) fn due(
        &mut self,
        source: LocalSource,
        prefixes: Vec<Prefix>,
        judge: bool,
        now: Instant,
    ) -> Vec<OwnChange> {
        self.locals.recent.retain(|_, r| r.pending || r.until > now);
        let shard = self.shard;
        // NOTE(interop): RFC 4271 §9.2.1.2 has us wait; BIRD, whose configuration this is then,
        // tells of its own routes as they are.
        let unpaced = self.s.cx.policies.as_in_bird();
        let mut changes = Vec::new();
        let here = prefixes.into_iter().filter(|p| shard.has(*p));
        let each = here.flat_map(|p| {
            let paths = self.own_paths(source, p);
            paths.into_iter().map(move |n| (p, n))
        });
        for (prefix, path) in each.collect::<Vec<_>>() {
            let want = self.wanted(source, prefix, path);
            let has = self.own_route(source, prefix, path);
            let same = match (&has, &want) {
                (None, None) => true,
                (Some(has), Some(want)) => *has == want.pack(),
                _ => false,
            };
            let key = (source, prefix, path);
            if same {
                self.locals
                    .recent
                    .entry(key)
                    .and_modify(|r| r.pending = false);
                if !(judge && want.is_some()) {
                    continue;
                }
            } else if want.is_some() && source != LocalSource::Learned && !unpaced {
                if let Some(recent) = self.locals.recent.get_mut(&key)
                    && recent.until > now
                {
                    recent.pending = true;
                    continue;
                }
                let interval = self.locals.jitter.apply(ORIGINATION_INTERVAL);
                let recent = Recent {
                    until: now + interval,
                    pending: false,
                };
                self.locals.recent.insert(key, recent);
            } else {
                self.locals
                    .recent
                    .entry(key)
                    .and_modify(|r| r.pending = false);
            }
            changes.push((source, prefix, path, want));
        }
        changes
    }

    /// The numbers of the routes to `prefix` from `source` that there are or are to be.
    ///
    /// Time: O(k), k the routes to the destination.
    fn own_paths(&self, source: LocalSource, prefix: Prefix) -> Vec<u32> {
        let mut paths = Vec::new();
        match source {
            LocalSource::Originated => {
                let further = &self.locals.config.further;
                let further = further.range((prefix, 1)..=(prefix, u32::MAX));
                paths.push(0);
                paths.extend(further.map(|(k, _)| k.1));
            }
            LocalSource::Learned => {
                paths.extend(self.locals.found(prefix).map(|(n, _)| u32::from(n)));
            }
            LocalSource::Redistributed => paths.extend(0..=self.path_of_kernel()),
            _ => paths.push(0),
        }
        let has_several = [
            LocalSource::Originated,
            LocalSource::Learned,
            LocalSource::Redistributed,
        ];
        if has_several.contains(&source) {
            let table = self.tables.get(self.s.cx.names.family(prefix));
            if let (Some(id), Some(dest)) =
                (self.s.id(source.addr()), table.and_then(|t| t.get(prefix)))
            {
                paths.extend(dest.ids_of(id));
            }
            paths.sort_unstable();
            paths.dedup();
        }
        paths
    }

    /// The attributes our route to `prefix` from `source` with the number `path` has before
    /// import policy, if there is one.
    pub(crate) fn own_route(
        &self,
        source: LocalSource,
        prefix: Prefix,
        path: u32,
    ) -> Option<Arc<AttrSet>> {
        let id = self.s.id(source.addr())?;
        let family = self.s.cx.names.family(prefix);
        let dest = self.tables.get(family)?.get(prefix)?;
        let i = dest.position(id, path)?;
        Some(self.s.pool().received(dest.route(i)))
    }

    /// Put our routes in the Adj-RIBs-In, or take them out, and tell
    /// everyone, once for each prefix however many of our routes to it
    /// change.
    pub(crate) fn apply_own(&mut self, changes: Vec<OwnChange>, now: Instant, out: &mut impl Sink) {
        if changes.is_empty() {
            return;
        }
        for (source, ..) in &changes {
            if self.s.id(source.addr()).is_none() {
                let info = self.own_info(*source);
                self.peer_up(info, now, out);
            }
        }
        // invariant: added above, and never taken down.
        let ids = LocalSource::ALL.map(|s| (s, self.s.id(s.addr())));
        let of = |source| {
            (ids.iter().find(|(s, _)| *s == source))
                .and_then(|(_, id)| *id)
                .unwrap()
        };
        let mut scratch = self.scratch.take().unwrap_or_default();
        let best_alone = !self.s.follows_more();
        let cx = &mut self.s.cx;
        let decide = Decide {
            peers: &self.s.peers,
            ranking: cx.acting.ranking,
            best_alone,
        };
        let nexthops = &mut self.s.nexthops;
        // What the changes come to for each source.
        let mut counts = ids.map(|(_, id)| (id, Counts::default()));
        for (source, prefix, path, want) in changes {
            let id = of(source);
            // invariant: `of` found it there.
            let count = counts.iter_mut().find(|(i, _)| *i == Some(id)).unwrap();
            let family = cx.names.family(prefix);
            let Some(attrs) = want else {
                if let Some(table) = self.tables.get_mut(family) {
                    withdraw(
                        decide,
                        nexthops,
                        table,
                        family,
                        prefix,
                        (id, path),
                        &mut scratch,
                    );
                    scratch.move_counts(&mut count.1);
                }
                continue;
            };
            let hops = attrs.extra.as_ref().and_then(|e| e.hops.as_ref());
            self.s.hops_given |= hops.is_some();
            let attrs = nexthops.pool.intern(attrs);
            // RFC 8481 §4: validated like any route, with our AS as the
            // origin (RFC 6811 §2, an empty `AS_PATH`).
            let origin = RouteOrigin::from_as_path(&attrs.as_path(), cx.us.outside);
            if family.is_unicast()
                && source != LocalSource::Crossed
                && cx.validation.rov(prefix, origin) == RovState::Invalid
            {
                scratch
                    .ignored
                    .push(Output::OwnRouteInvalid { source, prefix });
            }
            let part = Part {
                family,
                peer: id,
                origin,
                aspa: AspaState::Disabled,
                damper: None,
                attrs: &attrs,
            };
            // invariant: `id` is that of a peer.
            let info = &self.s.peers[id.index()].as_ref().unwrap().info;
            let target = (prefix, path);
            receive(
                cx,
                (decide, &mut *nexthops),
                &mut self.tables,
                info,
                &part,
                target,
                &mut scratch,
            );
            scratch.move_counts(&mut count.1);
            scratch.released.push(attrs);
        }
        for (id, count) in counts {
            if let Some(id) = id {
                scratch.counts = count;
                scratch.count_into(self.s.peer_mut(id));
            }
        }
        for o in scratch.ignored.drain(..) {
            out.put(o);
        }
        merge_all(&mut scratch.dirty, &mut scratch.order);
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }

    /// What stands for the neighbor that `source` is not.
    fn own_info(&self, source: LocalSource) -> PeerInfo {
        PeerInfo {
            damping: None,
            filters: Vec::new(),
            addr: source.addr(),
            local_addr: source.addr(),
            remote_as: self.s.cx.us.member,
            // The lowest identifier there is (RFC 6286 §2.1), where nobody
            // told ours.
            router_id: (self.s.cx.router_id)
                .or_else(|| RouterId::new(1))
                .expect("1 is an identifier"),
            // Not learned from an internal peer, so every peer may have
            // them (RFC 4271 §9.2).
            kind: PeerKind::External,
            // Nothing is sent to it.
            families: Vec::new(),
            receive_families: Vec::new(),
            four_octet_as: true,
            extended_messages: false,
            route_refresh: false,
            extended_next_hop: Vec::new(),
            advertisement_interval: Duration::ZERO,
            prefix_limits: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            enhanced_refresh: None,
            reflector: None,
            options: SessionOptions {
                // The operator's own rules, or what other protocols and tables hand on.
                flow_validation: FlowValidation::Off,
                ..SessionOptions::default()
            },
        }
    }
}
