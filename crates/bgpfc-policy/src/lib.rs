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

pub mod prefix_list;
pub mod regex;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;

use bgpfc_config::ast::{Action, CommunityOp, Config, Match, Neighbor, SetAction};
use bgpfc_config::error::Pos;
use bgpfc_rib::{Imported, PathAttrs, PeerInfo, Policies, RovState, Verdict};
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};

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
    Origin(Origin),
    Neighbor(IpAddr),
    Attribute(u8),
    Rpki(RovState),
}

#[derive(Clone, Debug)]
struct Term {
    clauses: Vec<Clause>,
    /// The `set` actions on the attributes, in order.
    sets: Vec<SetAction>,
    /// The state the term's last `set rpki` sets, which needs no copy of
    /// the attributes.
    rov: Option<RovState>,
    action: Action,
}

#[derive(Clone, Debug)]
struct Policy {
    terms: Vec<Term>,
    /// Whether a term matches the validation state: without one, the
    /// verdict and the state set are the same whatever the route's state.
    reads_rov: bool,
}

/// Every policy and prefix list of a configuration, compiled.
#[derive(Clone, Debug, Default)]
pub struct PolicySet {
    prefix_lists: Vec<PrefixList>,
    policies: Vec<Policy>,
    /// Each policy's index in `policies`.
    names: HashMap<String, usize>,
}

/// The route a policy looks at.
#[derive(Clone, Copy, Debug)]
pub struct Route<'a> {
    /// The destination.
    pub prefix: Prefix,
    /// Its family.
    pub family: AddressFamily,
    /// Its attributes.
    pub attrs: &'a PathAttrs,
    /// The peer the route came from (import) or goes to (export); what
    /// `match neighbor` compares.
    pub neighbor: IpAddr,
    /// That peer's AS.
    pub remote_as: Asn,
    /// Our AS; what `set as-path remove-private ... replace` puts in.
    pub local_as: Asn,
    /// Our address on that peer's session; what `set next-hop self` uses.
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
}

impl PolicySet {
    /// Compile every policy in `cfg`. The configuration has already been
    /// validated, so references resolve; only AS-path regexes can fail.
    ///
    /// # Errors
    /// One [`PolicyError`] per term whose regex does not compile.
    pub fn compile(cfg: &Config) -> Result<PolicySet, Vec<PolicyError>> {
        let mut errors = Vec::new();
        let list_index: HashMap<&str, usize> = cfg
            .prefix_lists
            .iter()
            .enumerate()
            .map(|(i, l)| (l.name.as_str(), i))
            .collect();
        let prefix_lists = cfg
            .prefix_lists
            .iter()
            .map(|l| PrefixList::new(&l.entries))
            .collect();
        let mut policies = Vec::new();
        let mut names = HashMap::new();
        for p in &cfg.policies {
            let mut terms = Vec::new();
            for t in &p.terms {
                let mut clauses = Vec::new();
                for m in &t.matches {
                    let clause = match m {
                        Match::Prefix(e) => Clause::Prefix(PrefixRule::new(e)),
                        Match::PrefixList(name) => {
                            let Some(i) = list_index.get(name.as_str()) else {
                                errors.push(PolicyError {
                                    pos: t.pos,
                                    message: format!("undefined prefix-list `{name}`"),
                                });
                                continue;
                            };
                            Clause::PrefixList(*i)
                        }
                        Match::AsPath(pattern) => match AsPathRegex::new(pattern) {
                            Ok(re) => Clause::AsPath(re),
                            Err(e) => {
                                errors.push(PolicyError {
                                    pos: t.pos,
                                    message: format!(
                                        "term `{}`: as-path regex \"{pattern}\" {e}",
                                        t.name
                                    ),
                                });
                                continue;
                            }
                        },
                        Match::Community(c) => Clause::Community(*c),
                        Match::ExtCommunity(c) => Clause::ExtCommunity(*c),
                        Match::LargeCommunity(c) => Clause::LargeCommunity(*c),
                        Match::Origin(o) => Clause::Origin(*o),
                        Match::Neighbor(a) => Clause::Neighbor(*a),
                        Match::Attribute(code) => Clause::Attribute(*code),
                        Match::Rpki(state) => Clause::Rpki(*state),
                    };
                    clauses.push(clause);
                }
                // The term's clauses are tested before any of its actions,
                // so where `set rpki` stands among them does not matter, and
                // a later one replaces an earlier one.
                let rov = t.sets.iter().rev().find_map(|s| match s {
                    SetAction::Rpki(state) => Some(*state),
                    _ => None,
                });
                terms.push(Term {
                    clauses,
                    sets: t
                        .sets
                        .iter()
                        .filter(|s| !matches!(s, SetAction::Rpki(_)))
                        .cloned()
                        .collect(),
                    rov,
                    action: t.action,
                });
            }
            let reads_rov = terms
                .iter()
                .any(|t| t.clauses.iter().any(|c| matches!(c, Clause::Rpki(_))));
            names.insert(p.name.clone(), policies.len());
            policies.push(Policy { terms, reads_rov });
        }
        if errors.is_empty() {
            Ok(PolicySet {
                prefix_lists,
                policies,
                names,
            })
        } else {
            Err(errors)
        }
    }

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
        let Some(policy) = index.and_then(|i| self.policies.get(i)) else {
            return Verdict::Reject.into();
        };
        let mut modified: Option<PathAttrs> = None;
        let mut rov_set: Option<RovState> = None;
        for term in &policy.terms {
            let attrs = modified.as_ref().unwrap_or(route.attrs);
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
            if !term.sets.is_empty() {
                let mut a = modified.take().unwrap_or_else(|| route.attrs.clone());
                for s in &term.sets {
                    apply(s, &mut a, route);
                }
                a.normalise();
                modified = Some(a);
            }
            if term.rov.is_some() {
                rov_set = term.rov;
            }
            match term.action {
                Action::Accept => {
                    return Imported {
                        verdict: modified.map_or(Verdict::Accept, Verdict::Modified),
                        rov: rov_set,
                    };
                }
                // A rejected route is used with no state.
                Action::Reject => return Verdict::Reject.into(),
                Action::Next => {}
            }
        }
        Verdict::Reject.into()
    }

    fn holds(&self, clause: &Clause, route: &Route<'_>, attrs: &PathAttrs, rov: RovState) -> bool {
        match clause {
            Clause::Prefix(r) => r.matches(route.prefix),
            Clause::PrefixList(i) => self.prefix_lists[*i].matches(route.prefix),
            Clause::AsPath(re) => re.matches(attrs.as_path.asns(), attrs.as_path.asns().count()),
            Clause::Community(c) => attrs.has_community(*c),
            Clause::ExtCommunity(c) => attrs.ext_communities.binary_search(c).is_ok(),
            Clause::LargeCommunity(c) => attrs.large_communities.binary_search(c).is_ok(),
            Clause::Origin(o) => attrs.origin == *o,
            Clause::Neighbor(a) => route.neighbor == *a,
            Clause::Attribute(code) => attrs.unknown.iter().any(|u| u.code == *code),
            // RFC 6811 §3; `not-found` holds for `disabled` too (RFC 6811
            // §2: a route not validated SHOULD read as NotFound).
            Clause::Rpki(wanted) => rov.satisfies(*wanted),
        }
    }
}

fn apply(set: &SetAction, a: &mut PathAttrs, route: &Route<'_>) {
    match set {
        // invariant: `PolicySet::compile` keeps it out of a term's `sets`
        // and in its `rov`: it sets no attribute.
        SetAction::Rpki(_) => {}
        SetAction::LocalPref(v) => a.local_pref = Some(*v),
        SetAction::Med(v) => {
            a.med = *v;
            // RFC 4271 §5.1.4: this one is policy's, not a neighboring
            // AS's, so an external peer may be sent it. (On import the RIB
            // drops the mark: there it is a preference of this AS.)
            a.policy_med = v.is_some();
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
        SetAction::NextHopSelf { all } => {
            // RFC 4456 §10: a reflector leaves the next hop of what it
            // reflects alone, whatever this makes of it, unless told `all`.
            a.policy_next_hop = *all;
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

fn edit<T: Copy + Ord>(set: &mut Box<[T]>, op: CommunityOp, vals: &[T]) {
    let mut v = std::mem::take(set).into_vec();
    match op {
        CommunityOp::Add => v.extend_from_slice(vals),
        CommunityOp::Remove => v.retain(|c| !vals.contains(c)),
        CommunityOp::Replace => {
            v.clear();
            v.extend_from_slice(vals);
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
        Ok(Engine {
            set,
            local_as: cfg.local_as,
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

    fn run(
        &self,
        which: fn(NeighborPolicies) -> Option<usize>,
        peer: &PeerInfo,
        route: &Route<'_>,
    ) -> Imported {
        match self.policies_of(peer) {
            Some(p) => self.set.run_at(which(p), route),
            // A peer without configured policies gets nothing and gives
            // nothing (docs/config.md: every neighbor names both).
            None => Verdict::Reject.into(),
        }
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
        attrs: &PathAttrs,
        rov: RovState,
    ) -> Imported {
        let route = Route {
            prefix,
            family,
            attrs,
            neighbor: peer.addr,
            remote_as: peer.remote_as,
            local_as: self.local_as,
            local_addr: peer.local_addr,
            extended_next_hop: peer.extended_next_hop.contains(&family),
            rov,
        };
        self.run(|n| n.0, peer, &route)
    }

    fn export(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &PathAttrs,
        rov: RovState,
    ) -> Verdict {
        let route = Route {
            prefix,
            family,
            attrs,
            neighbor: peer.addr,
            remote_as: peer.remote_as,
            local_as: self.local_as,
            local_addr: peer.local_addr,
            extended_next_hop: peer.extended_next_hop.contains(&family),
            rov,
        };
        self.run(|n| n.1, peer, &route).verdict
    }

    /// Whether the neighbor's import policy has a `match rpki` clause. A
    /// peer with no policy configured is rejected whatever its routes'
    /// state.
    fn import_reads_rov(&self, peer: &PeerInfo) -> bool {
        self.policies_of(peer)
            .is_some_and(|p| self.set.reads_rov_at(p.0))
    }
}

#[cfg(test)]
mod tests;
