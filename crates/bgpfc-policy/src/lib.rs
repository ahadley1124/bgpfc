//! Routing policy (AGENTS.md §3, "Policy"): ordered terms of match clauses
//! and set actions, compiled from the configuration and evaluated per
//! route on import and export.
//!
//! Implements: RFC 4271 §9.1.1 (local policy sets the degree of
//! preference), §9.1.3 (export policy); RFC 1997, 4360, 8092 (community
//! matching and setting); RFC 8950 §5 (`next-hop self` on an IPv6 session
//! gives IPv4 routes our IPv6 address once negotiated); RFC 6811 §3
//! (`match rpki`, `set rpki`: "the ability to match and set the
//! validation state of routes as part of its route policy filtering
//! function"); `docs/config.md`, "Policies".
#![forbid(unsafe_code)]

pub mod bird;
pub mod community_set;
mod compile;
pub mod prefix_list;
pub mod regex;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;

use bgpfc_config::ast::{Action, CommunityOp, Config, Neighbor, SetAction, SetAigp};
use bgpfc_config::community::CommunityKind;
use bgpfc_config::error::Pos;
use bgpfc_rib::{
    AttrSet, Checks, Egress, ForKernel, Forward, Imported, LocalSource, PathAttrs, PeerInfo,
    Policies, RovState, ValidationSource, Verdict,
};
use bgpfc_wire::aigp::Aigp;
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::bgpsec::Verdict as PathVerdict;
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};
use bgpfc_wire::update::PeerKind;

use bird::{Channels, Kernel, Names};

pub use bird::{OfBabel, OfOspf, OfRip, number_of};
pub use community_set::CommunitySet;
pub use prefix_list::{PrefixList, PrefixRule};
pub use regex::{AsPathRegex, RegexError};

/// A policy that could not be compiled: `pos` points at the term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    /// Where in the configuration file.
    pub pos: Pos,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.pos, self.message)
    }
}

impl std::error::Error for PolicyError {}

/// What a term matches on, with everything precompiled.
#[derive(Clone, Debug)]
enum Clause {
    Prefix(PrefixRule),
    PrefixList(usize),
    AsPath(AsPathRegex),
    Community(Community),
    ExtCommunity(ExtendedCommunity),
    LargeCommunity(LargeCommunity),
    /// With the AS of the peer as the rest.
    PeerCommunity(u16),
    PeerLargeCommunity(u32, u32),
    CommunitySet(CommunityKind, usize),
    Origin(Origin),
    Neighbor(IpAddr),
    Attribute(u8),
    AsPathLength(u16, u16),
    Rpki(RovState),
    Bgpsec(Option<PathVerdict>),
    Family(AddressFamily),
}

/// A `set` action on the attributes, with any set it names looked up.
#[derive(Clone, Debug)]
enum Set {
    Action(SetAction),
    /// `remove set NAME`, or `keep set NAME`.
    Filter {
        kind: CommunityKind,
        keep: bool,
        set: usize,
    },
}

#[derive(Clone, Debug)]
struct Term {
    clauses: Vec<Clause>,
    /// The `set` actions on the attributes, in order.
    sets: Vec<Set>,
    /// The state the term's last `set rpki` sets, which needs no copy of
    /// the attributes.
    rov: Option<RovState>,
    /// `set damping off`, likewise.
    undamped: bool,
    action: Action,
}

impl Term {
    /// Whether what it does with a route depends on the address or the AS of the
    /// neighbor.
    fn reads_peer(&self) -> bool {
        let clause = |c: &Clause| {
            matches!(
                c,
                Clause::Neighbor(_) | Clause::PeerCommunity(_) | Clause::PeerLargeCommunity(..)
            )
        };
        // The AS of the neighbor is not taken for a private one.
        let set = |s: &Set| matches!(s, Set::Action(SetAction::RemovePrivate { .. }));
        self.clauses.iter().any(clause) || self.sets.iter().any(set)
    }
}

#[derive(Clone, Debug)]
struct Policy {
    terms: Vec<Term>,
    /// Whether a term matches the validation state: without one, the
    /// verdict and the state set are the same whatever the route's state.
    reads_rov: bool,
    /// Which sets of validation states it asks for, one after the other: whether the route's is
    /// in one is all that it knows of it.
    states: Vec<Vec<RovState>>,
    /// What it asks of the validation data itself.
    checks: Checks,
    /// Whether it depends on who the neighbor is.
    reads_peer: bool,
    /// The filters of a configuration in BIRD's language, in place of terms.
    channels: Option<Channels>,
}

/// Every policy and prefix list of a configuration, compiled.
#[derive(Clone, Debug, Default)]
pub struct PolicySet {
    prefix_lists: Vec<PrefixList>,
    community_sets: Vec<CommunitySet>,
    policies: Vec<Policy>,
    /// Each policy's index in `policies`.
    names: HashMap<String, usize>,
    /// What filters know the neighbors by.
    protocols: Names,
    /// What of the routes goes to the kernel.
    kernel: Kernel,
}

/// The route a policy looks at.
#[derive(Clone, Copy, Debug)]
pub struct Route<'a> {
    /// The destination.
    pub prefix: Prefix,
    /// Its family.
    pub family: AddressFamily,
    /// Its attributes.
    pub attrs: &'a AttrSet,
    /// The peer the route came from (import) or goes to (export); what
    /// `match neighbor` compares.
    pub neighbor: IpAddr,
    /// What kind of a neighbor that is.
    pub kind: PeerKind,
    /// That peer's AS.
    pub remote_as: Asn,
    /// Our AS; what `set as-path remove-private ... replace` puts in.
    pub local_as: Asn,
    /// Our address towards that peer, of the kind that the route wants if there is one; what
    /// `set next-hop self` uses.
    pub local_addr: IpAddr,
    /// Routes of the route's family may go to the peer with an IPv6 next
    /// hop, since it advertised Extended Next Hop Encoding for the family,
    /// and so did we (RFC 8950 §4): an IPv4 route may take an IPv6
    /// `local_addr` as its next hop.
    pub extended_next_hop: bool,
    /// The route's origin validation state, which `match rpki` compares
    /// (RFC 6811 §3): on import the one the lookup gave it (RFC 6811 §2),
    /// on export the one it is used with. A `set rpki` replaces it for
    /// the terms after it.
    pub rov: RovState,
    /// On export, what says its state as it leaves (RFC 8893 §3).
    pub egress: Option<&'a Egress<'a>>,
}

impl PolicySet {
    /// Whether a policy called `name` exists.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    /// Whether what policy `name` makes of a route can depend on the
    /// route's validation state: whether one of its terms has a `match
    /// rpki` clause. A `set rpki` alone sets the same state whatever the
    /// route's. An unknown policy rejects everything, so it does not.
    #[must_use]
    pub fn reads_rov(&self, name: &str) -> bool {
        self.reads_rov_at(self.names.get(name).copied())
    }

    fn reads_rov_at(&self, index: Option<usize>) -> bool {
        index
            .and_then(|i| self.policies.get(i))
            .is_some_and(|p| p.reads_rov)
    }

    /// Run policy `name` on `route`: whether and with which attributes the
    /// route is accepted, and the validation state a `set rpki` gave it
    /// (RFC 6811 §3), if the route is accepted and one did. An unknown
    /// policy rejects, as does a policy no term of which decides
    /// (`docs/config.md`, "Policies").
    #[must_use]
    pub fn run(&self, name: &str, route: &Route<'_>) -> Imported {
        self.run_at(self.names.get(name).copied(), route)
    }

    /// [`PolicySet::run`]'s verdict alone, as export policy needs it.
    #[must_use]
    pub fn evaluate(&self, name: &str, route: &Route<'_>) -> Verdict {
        self.run(name, route).verdict
    }

    /// Run the policy at `index` (from `names`); `None` rejects, as an
    /// unknown policy does.
    fn run_at(&self, index: Option<usize>, route: &Route<'_>) -> Imported {
        let (verdict, rov, undamped) = self.run_next(index, route, &mut None);
        // invariant: there was nothing to be the same as.
        let verdict = verdict.unwrap_or(Verdict::Reject);
        Imported {
            verdict,
            rov,
            undamped,
        }
    }

    /// The same as [`Policies::import_next`] has it. What a policy does to the attributes
    /// has a number if one term does it, which accepts the route: that of the term. A
    /// change depends on nothing of the route but its attributes, its family and its
    /// neighbor ([`apply`]).
    fn run_next(
        &self,
        index: Option<usize>,
        route: &Route<'_>,
        last: &mut Option<usize>,
    ) -> (Option<Verdict>, Option<RovState>, bool) {
        let policy = index.and_then(|i| self.policies.get(i));
        if let Some(channels) = policy.and_then(|p| p.channels.as_ref()) {
            let verdict = bird::run_next(channels, &self.protocols, route, last);
            return (verdict, None, false);
        }
        let before = last.take();
        let rejected = (Some(Verdict::Reject), None, false);
        let Some(policy) = policy else {
            return rejected;
        };
        // As the terms so far leave it, for the clauses of the next.
        let mut modified: Option<Arc<AttrSet>> = None;
        let mut rov_set: Option<RovState> = None;
        let mut undamped = false;
        for (n, term) in policy.terms.iter().enumerate() {
            let attrs = modified.as_deref().unwrap_or(route.attrs);
            // A later term sees the state an earlier one set, as it sees
            // the attributes an earlier one set.
            let rov = rov_set.unwrap_or(route.rov);
            if !term
                .clauses
                .iter()
                .all(|c| self.holds(c, route, attrs, rov))
            {
                continue;
            }
            if term.rov.is_some() {
                rov_set = term.rov;
            }
            undamped |= term.undamped;
            let mut changed = None;
            if !term.sets.is_empty() {
                if modified.is_none() && term.action == Action::Accept {
                    *last = Some(n);
                    if before == *last {
                        return (None, rov_set, undamped);
                    }
                }
                let mut a = attrs.unpack();
                for s in &term.sets {
                    match s {
                        Set::Action(action) => apply(action, &mut a, route),
                        Set::Filter { kind, keep, set } => {
                            self.community_sets[*set].filter(*kind, *keep, &mut a);
                        }
                    }
                }
                a.normalise();
                changed = Some(a);
            }
            match term.action {
                Action::Accept => {
                    let verdict = match (changed, modified) {
                        (Some(a), _) => Verdict::Modified(a.into()),
                        (None, Some(a)) => Verdict::Modified(a.unpack().into()),
                        (None, None) => Verdict::Accept,
                    };
                    return (Some(verdict), rov_set, undamped);
                }
                // A rejected route is used with no state.
                Action::Reject => return rejected,
                Action::Next => modified = changed.map(Arc::<AttrSet>::from).or(modified),
            }
        }
        rejected
    }

    fn holds(&self, clause: &Clause, route: &Route<'_>, attrs: &AttrSet, rov: RovState) -> bool {
        match clause {
            Clause::Prefix(r) => r.matches(route.prefix),
            Clause::PrefixList(i) => self.prefix_lists[*i].matches(route.prefix),
            Clause::AsPath(re) => {
                // The path as the world sees it: without Member-ASes.
                let path = attrs.as_path();
                re.matches(path.outside_asns(), path.outside_asns().count())
            }
            Clause::Community(c) => attrs.has_community(*c),
            Clause::ExtCommunity(c) => attrs.ext_communities().any(|a| a == *c),
            Clause::LargeCommunity(c) => attrs.large_communities().any(|a| a == *c),
            // An AS of more than two octets has none.
            Clause::PeerCommunity(a) => u16::try_from(route.remote_as.0)
                .is_ok_and(|asn| attrs.has_community(Community::new(*a, asn))),
            Clause::PeerLargeCommunity(a, b) => {
                let wanted = LargeCommunity {
                    global: *a,
                    local1: *b,
                    local2: route.remote_as.0,
                };
                attrs.large_communities().any(|c| c == wanted)
            }
            Clause::CommunitySet(kind, i) => self.community_sets[*i].any_of(*kind, attrs),
            Clause::Origin(o) => attrs.origin() == *o,
            Clause::Neighbor(a) => route.neighbor == *a,
            // As route selection counts it (RFC 4271 §9.1.2.2 a)).
            Clause::AsPathLength(least, most) => (*least..=*most).contains(&attrs.hop_count()),
            Clause::Attribute(code) => attrs.unknown().iter().any(|u| u.code == *code),
            // RFC 6811 §3; `not-found` holds for `disabled` too (RFC 6811
            // §2: a route not validated SHOULD read as NotFound).
            // RFC 8893 §3: on export, of the route as the terms before have
            // made it.
            Clause::Rpki(wanted) => (route.egress)
                .map_or(rov, |e| e.state(attrs.as_path()))
                .satisfies(*wanted),
            // RFC 8205 §5.1: "the handling of the validation states, is a matter of local
            // policy".
            Clause::Bgpsec(wanted) => attrs.signed().map(|s| s.verdict) == *wanted,
            Clause::Family(family) => route.family == *family,
        }
    }
}

fn apply(set: &SetAction, a: &mut PathAttrs, route: &Route<'_>) {
    match set {
        // invariant: `PolicySet::compile` keeps the state in a term's `rov`,
        // as it sets no attribute, and makes a `Set::Filter` of the other.
        SetAction::Rpki(_) | SetAction::Undamped | SetAction::FilterCommunities { .. } => {}
        SetAction::LocalPref(v) => a.local_pref = Some(*v),
        SetAction::Med(v) => {
            a.med = *v;
            // RFC 4271 §5.1.4: this one is policy's, not a neighboring
            // AS's, so an external peer may be sent it. (On import the RIB
            // drops the mark: there it is a preference of this AS.)
            a.marks.med = v.is_some();
        }
        SetAction::Aigp(set) => {
            let metric = match set {
                SetAigp::None => None,
                SetAigp::Value(v) => Some(*v),
                // The MED a kernel route comes with (`redistribute`).
                SetAigp::KernelMetric => route.attrs.med().map(u64::from),
            };
            a.aigp = metric.map(|m| Box::new(Aigp::new(m)));
        }
        SetAction::Community(op, vals) => edit(&mut a.communities, *op, vals),
        SetAction::ExtCommunity(op, vals) => edit(&mut a.ext_communities, *op, vals),
        SetAction::LargeCommunity(op, vals) => edit(&mut a.large_communities, *op, vals),
        SetAction::RemoveAttributes(codes) => {
            if a.unknown.iter().any(|u| codes.contains(&u.code)) {
                let mut kept = std::mem::take(&mut a.unknown).into_vec();
                kept.retain(|u| !codes.contains(&u.code));
                a.unknown = kept.into_boxed_slice();
            }
        }
        SetAction::RemovePrivate {
            leading_only,
            replace,
        } => {
            // Our own AS is prepended after policy, and only for an external
            // neighbor (`docs/config.md`).
            let ours = replace.then_some(route.local_as);
            a.as_path = (a.as_path).without_private(*leading_only, ours, route.remote_as);
        }
        SetAction::AsPathPrepend(asns) => {
            // `prepend 1 2` yields `1 2 <path>`: prepend from the right.
            for asn in asns.iter().rev() {
                a.as_path = a.as_path.prepend(*asn);
            }
        }
        // RFC 7999 §3.3.
        SetAction::Blackhole => a.marks.forward = Forward::Discard,
        SetAction::NextHopSelf { all } => {
            a.marks.forward = Forward::NextHop;
            // RFC 4456 §10: a reflector leaves the next hop of what it
            // reflects alone, whatever this makes of it, unless told `all`.
            a.marks.next_hop = *all;
            a.next_hop = match (route.family, route.local_addr) {
                (AddressFamily::IPV4_UNICAST, IpAddr::V4(v4)) => NextHop::Ipv4(v4),
                // RFC 8950 §5: our own address is of the session's
                // protocol, which an IPv4 route may carry once RFC 8950 §4
                // negotiated it.
                (AddressFamily::IPV4_UNICAST, IpAddr::V6(v6)) if route.extended_next_hop => {
                    NextHop::Ipv6 {
                        global: v6,
                        link_local: None,
                    }
                }
                (AddressFamily::IPV6_UNICAST, IpAddr::V6(v6)) => NextHop::Ipv6 {
                    global: v6,
                    link_local: None,
                },
                // No address of the route's family on this session: keep
                // the next hop (the RIB's export rules apply the same way).
                _ => a.next_hop,
            };
        }
    }
}

/// Add those of `vals` that `set` has not, or remove every one of them, however often it is
/// there, or leave each of them once and nothing else.
fn edit<T: Copy + Ord>(set: &mut Box<[T]>, op: CommunityOp, vals: &[T]) {
    let mut v = std::mem::take(set).into_vec();
    if op == CommunityOp::Remove {
        v.retain(|c| !vals.contains(c));
    } else {
        if op == CommunityOp::Replace {
            v.clear();
        }
        for c in vals {
            if !v.contains(c) {
                v.push(*c);
            }
        }
    }
    *set = v.into_boxed_slice();
}

/// The policies of a configuration, applied per neighbor.
#[derive(Debug)]
pub struct Engine {
    set: PolicySet,
    /// Our AS.
    local_as: Asn,
    /// Import and export policy per neighbor, as indices into the set
    /// (`None`: no such policy, which rejects), in the order of the
    /// addresses.
    neighbors: Vec<(IpAddr, NeighborPolicies)>,
    /// Those of the neighbors of each `dynamic-neighbors` range, the longest
    /// prefix first.
    dynamic: Vec<(Prefix, NeighborPolicies)>,
    /// Those that the routes of our own go through; without one they are accepted, but for
    /// those of an IGP.
    own: Vec<(LocalSource, usize)>,
    /// Where in `neighbors` the one looked up last is. The RIB asks about
    /// the routes of one UPDATE, one peer, in a row; this spares searching
    /// for its address for each. A wrong guess costs only the search.
    last: AtomicUsize,
}

/// A neighbor's import and export policies, by index.
type NeighborPolicies = (Option<usize>, Option<usize>);

impl Engine {
    /// Compile `cfg` and remember which policies each neighbor uses.
    ///
    /// # Errors
    /// As [`PolicySet::compile`].
    pub fn new(cfg: &Config) -> Result<Engine, Vec<PolicyError>> {
        let set = PolicySet::compile(cfg)?;
        let index = |name: &str| set.names.get(name).copied();
        let of = |n: &Neighbor| (index(&n.import), index(&n.export));
        // Those that are there now go by their range, like those to come.
        let own = cfg.neighbors.iter().filter(|n| n.range.is_none());
        let mut neighbors: Vec<_> = own.map(|n| (n.addr, of(n))).collect();
        neighbors.sort_unstable_by_key(|n| n.0);
        let mut dynamic: Vec<_> = (cfg.dynamic.iter())
            .map(|d| (d.prefix, of(&d.neighbor)))
            .collect();
        dynamic.sort_unstable_by_key(|d| std::cmp::Reverse(d.0.prefix_len()));
        let own = [
            (
                LocalSource::Originated,
                cfg.originate.as_ref().and_then(|o| o.policy.as_ref()),
            ),
            (
                LocalSource::Redistributed,
                cfg.redistribute.as_ref().map(|r| &r.policy),
            ),
            (
                LocalSource::Learned,
                cfg.bird.as_ref().and_then(|b| b.igp_import.as_ref()),
            ),
            (
                LocalSource::Crossed,
                cfg.bird.as_ref().and_then(|b| b.crossing_import.as_ref()),
            ),
        ];
        let own = (own.into_iter())
            .filter_map(|(source, name)| Some((source, index(name?)?)))
            .collect();
        Ok(Engine {
            set,
            own,
            local_as: cfg.outside_as(),
            neighbors,
            dynamic,
            last: AtomicUsize::new(0),
        })
    }

    /// The compiled policies.
    #[must_use]
    pub fn policies(&self) -> &PolicySet {
        &self.set
    }

    /// The policies of `peer`, `None` for a peer with none configured.
    fn policies_of(&self, peer: &PeerInfo) -> Option<NeighborPolicies> {
        if let Some((addr, p)) = self.neighbors.get(self.last.load(Relaxed))
            && *addr == peer.addr
        {
            return Some(*p);
        }
        let Ok(at) = (self.neighbors).binary_search_by_key(&peer.addr, |n| n.0) else {
            let range = self.dynamic.iter().find(|(p, _)| p.covers(peer.addr));
            return range.map(|(_, p)| *p);
        };
        self.last.store(at, Relaxed);
        self.neighbors.get(at).map(|n| n.1)
    }

    /// The policy of the routes of our own from `source`, if there is one.
    fn own(&self, source: LocalSource) -> Option<usize> {
        (self.own.iter())
            .find(|(s, _)| *s == source)
            .map(|(_, i)| *i)
    }

    /// A route from `peer`, or to it, as policies see it.
    fn route<'a>(
        &self,
        (peer, family, prefix): (&PeerInfo, AddressFamily, Prefix),
        attrs: &'a AttrSet,
        (rov, egress): (RovState, Option<&'a Egress<'a>>),
    ) -> Route<'a> {
        Route {
            prefix,
            family,
            attrs,
            neighbor: peer.addr,
            kind: peer.kind,
            remote_as: peer.remote_as,
            local_as: self.local_as,
            local_addr: peer.our_addr(family),
            extended_next_hop: peer.extended_next_hop.contains(&family),
            rov,
            egress,
        }
    }

    /// The route `from` that neighbor as it is looked at for the kernel and for an IGP.
    fn own_look<'a>(
        &self,
        (family, prefix): (AddressFamily, Prefix),
        from: IpAddr,
        attrs: &'a AttrSet,
        rov: RovState,
    ) -> Route<'a> {
        Route {
            prefix,
            family,
            attrs,
            neighbor: from,
            // Nothing that is done for them asks for these.
            kind: PeerKind::External,
            remote_as: self.local_as,
            local_as: self.local_as,
            local_addr: from,
            extended_next_hop: false,
            rov,
            egress: None,
        }
    }

    /// The export policy of `peer`; there is none for a peer without configured policies,
    /// which gets nothing and gives nothing (docs/config.md: every neighbor names both).
    fn export_policy(&self, peer: &PeerInfo) -> Option<usize> {
        self.policies_of(peer).and_then(|p| p.1)
    }
}

/// `match rpki` compares the `rov` the RIB passes: on import the state the
/// lookup gave the route, on export the one it is used with. Import
/// returns the state a `set rpki` set, which the RIB then uses the route
/// with (RFC 6811 §3). Validation keeps `set rpki` out of every policy a
/// neighbor exports with, so export sets none. An import policy without
/// `match rpki` tells the RIB that it does not read the state, which
/// spares the RIB asking it about a rejected route again with every other
/// state.
impl Policies for Engine {
    fn import(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Imported {
        let (verdict, rov, undamped) =
            self.import_next((peer, family, prefix), attrs, rov, &mut None);
        // invariant: there was no route before it.
        let verdict = verdict.unwrap_or(Verdict::Reject);
        Imported {
            verdict,
            rov,
            undamped,
        }
    }

    fn import_next(
        &self,
        (peer, family, prefix): (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
        last: &mut Option<usize>,
    ) -> (Option<Verdict>, Option<RovState>, bool) {
        let policy = match LocalSource::of(peer.addr) {
            Some(source) => {
                let own = self.own(source);
                if own.is_none() {
                    *last = None;
                    // A table that no route of theirs comes to has no filter for them.
                    let verdict = if source == LocalSource::Learned {
                        Verdict::Reject
                    } else {
                        Verdict::Accept
                    };
                    return (Some(verdict), None, false);
                }
                own
            }
            None => self.policies_of(peer).and_then(|p| p.0),
        };
        let route = self.route((peer, family, prefix), attrs, (rov, None));
        self.set.run_next(policy, &route, last)
    }

    fn export(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        let route = self.route((peer, family, prefix), attrs, (rov, None));
        self.set.run_at(self.export_policy(peer), &route).verdict
    }

    fn export_validated(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        egress: &Egress<'_>,
    ) -> Verdict {
        let verdict = self.export_next((peer, family, prefix), attrs, egress, &mut None);
        // invariant: there was no route before it.
        verdict.unwrap_or(Verdict::Reject)
    }

    fn export_next(
        &self,
        (peer, family, prefix): (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        egress: &Egress<'_>,
        last: &mut Option<usize>,
    ) -> Option<Verdict> {
        let state = (egress.used, Some(egress));
        let route = self.route((peer, family, prefix), attrs, state);
        self.set.run_next(self.export_policy(peer), &route, last).0
    }

    fn export_reads_rov(&self, peer: &PeerInfo) -> bool {
        self.policies_of(peer)
            .is_some_and(|p| self.set.reads_rov_at(p.1))
    }

    fn for_kernel(
        &self,
        from: IpAddr,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> ForKernel {
        let route = self.own_look((family, prefix), from, attrs, rov);
        self.set.kernel.asked(&self.set.protocols, &route)
    }

    fn asks_ways(&self) -> bool {
        self.set.protocols.asks_ways()
    }

    fn goes(&self, gateway: Option<IpAddr>, interface: Option<&str>) {
        self.set.protocols.goes(gateway, interface);
    }

    fn names(&self, family: AddressFamily, key: &[u8]) {
        self.set.protocols.names(family, key);
    }

    fn crosses(
        &self,
        source: u16,
        from: IpAddr,
        (family, prefix): (AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        let route = self.own_look((family, prefix), from, attrs, rov);
        self.set.kernel.crosses(source, &self.set.protocols, &route)
    }

    fn igps(&self) -> usize {
        self.set.kernel.igps()
    }

    fn for_igp(
        &self,
        igp: usize,
        from: IpAddr,
        (family, prefix): (AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
    ) -> Option<bgpfc_rib::igp::Told> {
        let route = self.own_look((family, prefix), from, attrs, rov);
        self.set.kernel.told(igp, &self.set.protocols, &route)
    }

    fn filters_kernel(&self) -> bool {
        self.set.kernel.filters()
    }

    fn direct(&self, prefix: Prefix, addr: IpAddr, name: &str, is_lit: bool) -> Option<u16> {
        self.set.kernel.direct(prefix, addr, name, is_lit)
    }

    fn as_in_bird(&self) -> bool {
        self.set.kernel.is_of_bird()
    }

    /// Whether the two export with one policy that does not ask who the neighbor is.
    fn exports_alike(&self, a: &PeerInfo, b: &PeerInfo) -> bool {
        let policy = |p: &PeerInfo| self.policies_of(p).and_then(|p| p.1);
        policy(a) == policy(b)
            && (policy(a).and_then(|p| self.set.policies.get(p))).is_none_or(|p| !p.reads_peer)
    }

    /// Whether the neighbor's import policy has a `match rpki` clause. A
    /// peer with no policy configured is rejected whatever its routes'
    /// state.
    fn import_reads_rov(&self, peer: &PeerInfo) -> bool {
        let import = match LocalSource::of(peer.addr) {
            Some(source) => self.own(source),
            None => self.policies_of(peer).and_then(|p| p.0),
        };
        self.set.reads_rov_at(import)
    }

    fn import_checks(&self, peer: &PeerInfo) -> Checks {
        let import = match LocalSource::of(peer.addr) {
            Some(source) => self.own(source),
            None => self.policies_of(peer).and_then(|p| p.0),
        };
        let policy = import.and_then(|i| self.set.policies.get(i));
        policy.map_or_else(Checks::default, |p| p.checks)
    }

    fn export_checks_paths(&self, peer: &PeerInfo) -> bool {
        let export = self.policies_of(peer).and_then(|p| p.1);
        let policy = export.and_then(|i| self.set.policies.get(i));
        policy.is_some_and(|p| p.checks.paths)
    }

    fn kernel_checks(&self) -> Checks {
        self.set.kernel.checks()
    }

    fn checks_with(&self, source: &Arc<dyn ValidationSource>) {
        self.set.protocols.checks_with(source);
    }

    fn import_tells_apart(&self, peer: &PeerInfo, a: RovState, b: RovState) -> bool {
        let import = match LocalSource::of(peer.addr) {
            Some(source) => self.own(source),
            None => self.policies_of(peer).and_then(|p| p.0),
        };
        let policy = import.and_then(|i| self.set.policies.get(i));
        let apart = |set: &Vec<RovState>| set.contains(&a) != set.contains(&b);
        policy.is_some_and(|p| p.states.iter().any(apart))
    }
}

#[cfg(test)]
mod tests;
