//! The validated configuration: what the daemon runs from.
//!
//! Positions are kept on the items a later validation error may need to
//! point at (neighbors, policies, terms, prefix lists); everything else is
//! plain data so that reload diffing can compare values.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::num::{NonZeroU8, NonZeroU32};
use std::ops::Range;
use std::path::PathBuf;
use std::time::Duration;

use bgpfc_rpki::{Aspa, AspaMode, Enforcement, RovState, Startup, Vrp};
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::bgpsec::Verdict;
use bgpfc_wire::capability::Capability;
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::orf;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::role::LocalRole;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, ClusterId, HoldTime, RestartTime, RouterId};
use bgpfc_wire::update::PeerKind;
use bgpfc_wire::vpn::{self, Label, RouteDistinguisher, RouteTarget};

use crate::community::{CommunityKind, CommunityPattern};
use crate::error::{ConfigError, Pos};

/// The `originate` block (RFC 4271 §9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Originate {
    /// Where it is.
    pub pos: Pos,
    /// The policy the routes go through, as an import policy; none accepts
    /// them as they are.
    pub policy: Option<String>,
    /// The networks, by prefix.
    pub networks: Vec<Network>,
}

/// A prefix of `originate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// The prefix.
    pub prefix: Prefix,
    /// `if-route yes`: only while the kernel has a route to it or to a
    /// prefix that covers it.
    pub if_route: bool,
    /// `discard yes`: with a kernel route that drops what no more specific
    /// one takes.
    pub discard: bool,
    /// Of a file in BIRD's language: where a static route goes, if somewhere.
    pub way: Option<Way>,
    /// `label-index N`: its place in the block of labels, for a route with labels (RFC
    /// 8669 §3.1).
    pub label_index: Option<u32>,
    /// `community`.
    pub communities: Vec<Community>,
    /// `large-community`.
    pub large_communities: Vec<LargeCommunity>,
    /// Of a file in BIRD's language, its protocol, by its place among
    /// [`Settings::protocols`](crate::bird::Settings::protocols).
    pub source: Option<u16>,
}

/// Where a static route goes, but for `blackhole`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    /// `via` an address on one of our networks.
    Gateway(IpAddr),
    /// `recursive`.
    Recursive(IpAddr),
    /// `via` an interface.
    Link(String),
    /// `via` an address, and `dev` with the interface that it is on.
    At {
        /// The address.
        router: IpAddr,
        /// The interface.
        interface: String,
        /// `onlink`: it is there though no network of ours says so.
        onlink: bool,
    },
    /// `unreachable`.
    Unreachable,
    /// `prohibit`.
    Prohibit,
    /// The same, with these labels on what goes there, the first one the outermost.
    Labeled(Box<Way>, Vec<u32>),
    /// Several of the first and the third kind, each with its `weight`.
    Several(Vec<(Way, u16)>),
    /// `check link`: this way, while the interface has a carrier.
    Lit(Box<Way>),
    /// `bfd`: this way, while a session of BFD with the router is up.
    Alive(Box<Way>),
}

impl Way {
    /// The way without what else it takes to go there, and without its labels.
    #[must_use]
    pub fn plain(&self) -> &Way {
        match self {
            Way::Labeled(way, _) | Way::Lit(way) | Way::Alive(way) => way.plain(),
            way => way,
        }
    }

    /// The routers in it whose interface it says.
    #[must_use]
    pub fn placed(&self) -> Vec<(IpAddr, &str)> {
        match self {
            Way::At {
                router, interface, ..
            } => vec![(*router, interface)],
            Way::Labeled(way, _) | Way::Lit(way) | Way::Alive(way) => way.placed(),
            Way::Several(all) => all.iter().flat_map(|(way, _)| way.placed()).collect(),
            _ => Vec::new(),
        }
    }

    /// The routers in it whose sessions of BFD have to be up, with the interface if it says one.
    #[must_use]
    pub fn watched(&self) -> Vec<(IpAddr, Option<&str>)> {
        match self {
            Way::Alive(way) => match way.plain() {
                Way::Gateway(a) => vec![(*a, None)],
                Way::At {
                    router, interface, ..
                } => vec![(*router, Some(interface))],
                _ => Vec::new(),
            },
            Way::Labeled(way, _) | Way::Lit(way) => way.watched(),
            Way::Several(all) => all.iter().flat_map(|(way, _)| way.watched()).collect(),
            _ => Vec::new(),
        }
    }
}

/// An `aggregate` block (RFC 4271 §9.2.2.2, RFC 9774 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aggregate {
    /// Where it is.
    pub pos: Pos,
    /// The aggregate.
    pub prefix: Prefix,
    /// `contributors`: the `prefix-list` with those that count among the
    /// more specific routes; none for all.
    pub contributors: Option<String>,
    /// `origin-as`: the AS its `AS_PATH` ends in, if not ours.
    pub origin_as: Option<Asn>,
    /// `summary-only yes`: external neighbors do not get the contributors
    /// beside it.
    pub summary_only: bool,
    /// `community`.
    pub communities: Vec<Community>,
    /// `large-community`.
    pub large_communities: Vec<LargeCommunity>,
}

/// The `redistribute kernel` block (RFC 4271 §9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redistribute {
    /// Where it is.
    pub pos: Pos,
    /// The `rtm_protocol`s of the routes, sorted.
    pub protocols: Vec<u8>,
    /// The policy that says which of them, as an import policy.
    pub policy: String,
    /// Of a file in BIRD's language, the protocol that those of a family and an `rtm_protocol` are
    /// of, as [`Network::source`] has it.
    pub sources: Vec<(Afi, u8, u16)>,
}

/// The most `threads` there may be.
pub const MOST_THREADS: std::num::NonZeroU16 = std::num::NonZeroU16::new(1024).unwrap();

/// `igp-cost connected|kernel-metric|off`: the interior cost to a next hop in route
/// selection (RFC 4271 §9.1.2.2 e)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IgpCost {
    /// None: the step is skipped.
    Off,
    /// The metric of the kernel route the next hop resolves through.
    KernelMetric,
    /// That of the protocol that has found the route, as in BIRD: none on a network of ours,
    /// and one above all others where no protocol says. Without a protocol that says, a next
    /// hop on a network of ours goes before one behind a router: `connected`.
    #[default]
    Learned,
}

/// `maximum-paths` and `multipath-relax`: how many routes to a destination,
/// level with the best through RFC 4271 §9.1.2.2 e), the FIB gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Multipath {
    /// `external N`: routes from external neighbors, 1 by default.
    pub external: u8,
    /// `internal N`: routes from internal neighbors, 1 by default.
    pub internal: u8,
    /// `multipath-relax`: whether routes from different neighboring ASes
    /// may be used together.
    pub relax: bool,
}

impl Multipath {
    /// The most `maximum-paths` takes.
    pub const MAX: u8 = 64;
}

impl Default for Multipath {
    fn default() -> Self {
        Multipath {
            external: 1,
            internal: 1,
            relax: false,
        }
    }
}

/// `confederation` (RFC 5065).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confederation {
    /// `identifier`: the AS Confederation Identifier.
    pub identifier: Asn,
    /// `members`: the Member-AS Numbers of the others, in order.
    pub members: Vec<Asn>,
}

/// A whole configuration file, after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `router-id`: our BGP Identifier (RFC 4271 §4.2).
    pub router_id: RouterId,
    /// `local-as`: our AS (RFC 4271 §4.2; never 0, RFC 7607 §2).
    pub local_as: Asn,
    /// `confederation`: the one we are in, with `local-as` our Member-AS.
    pub confederation: Option<Confederation>,
    /// `cluster-id`: our `CLUSTER_ID` as a route reflector (RFC 4456 §7).
    /// `None` takes the `router-id`: a cluster with a single reflector
    /// "will be identified by the BGP Identifier of the RR".
    pub cluster_id: Option<ClusterId>,
    /// `client-to-client-reflection`: the routes of one route reflector
    /// client go to the others (RFC 4456 §6). On by default; off where the
    /// clients are fully meshed.
    pub client_to_client: bool,
    /// `maximum-paths` and `multipath-relax`.
    pub multipath: Multipath,
    /// `mpls { ... }`: the labels that we give.
    pub mpls: Option<Mpls>,
    /// `srv6 { ... }`: routes to IP prefixes go over `SRv6` where they say so.
    pub srv6: Option<Srv6>,
    /// `bgpsec { key-file PATH; }`: the key that we sign paths with (RFC 8205).
    pub signing_key: Option<PathBuf>,
    /// `igp-cost`: where the interior cost to a next hop comes from.
    pub igp_cost: IgpCost,
    /// `resolve-via-default yes`, the default: a next hop that no other route of the kernel's
    /// covers resolves through a default route.
    pub resolve_via_default: bool,
    /// `threads`: over how many cores the route table is at the most; `None` for as many as there
    /// are.
    pub threads: Option<std::num::NonZeroU16>,
    /// `route-times`: whether it is kept when each route last changed.
    pub route_times: bool,
    /// `originate`: the networks we announce of our own.
    pub originate: Option<Originate>,
    /// `redistribute kernel`: the kernel's routes we announce.
    pub redistribute: Option<Redistribute>,
    /// `aggregate`, by prefix.
    pub aggregates: Vec<Aggregate>,
    /// `log { level ...; }`.
    pub log_level: bgpfc_log::Level,
    /// Where the log goes; none is stderr.
    pub logs: Vec<bgpfc_log::Target>,
    /// `listen { ... }` blocks; `[::]:179` when none is given.
    pub listen: Vec<SocketAddr>,
    /// `fib { ... }`.
    pub fib: Fib,
    /// `control { ... }`.
    pub control: Control,
    /// `rpki { ... }`; [`Rpki::implicit`] when there is none.
    pub rpki: Rpki,
    /// `convergence { ... }`: what is done around the start and the stop.
    pub convergence: Convergence,
    /// `flowspec { ... }`: what is done with flow specifications.
    pub flowspec: Flowspec,
    /// `mrt { ... }`; nothing is written without one.
    pub mrt: Mrt,
    /// `bmp-station NAME { ... }` blocks, in file order.
    pub bmp_stations: Vec<BmpStation>,
    /// `netns`: the file of the network namespace bgpfcd joins at startup,
    /// as [`netns_path`](crate::netns_path) resolves it; `None` runs it in
    /// the namespace it is started in.
    pub netns: Option<PathBuf>,
    /// `vrf`: the VRF whose neighbors and routes these are, by the name of its interface;
    /// `None` for the default one.
    pub vrf: Option<Vrf>,
    /// `prefix-list NAME { ... }` blocks, in file order.
    pub prefix_lists: Vec<PrefixList>,
    /// `community-set`, `ext-community-set` and `large-community-set` blocks,
    /// in file order.
    pub community_sets: Vec<CommunitySet>,
    /// `policy NAME { ... }` blocks, in file order.
    pub policies: Vec<Policy>,
    /// `tcp-ao NAME { ... }` blocks, in file order.
    pub ao_chains: Vec<AoChain>,
    /// `neighbor ADDR { ... }` blocks, in file order.
    pub neighbors: Vec<Neighbor>,
    /// `dynamic-neighbors PREFIX { ... }` blocks, in file order.
    pub dynamic: Vec<DynamicNeighbors>,
    /// What a file in BIRD's language has besides; `None` for one in our own.
    pub bird: Option<Box<crate::bird::Settings>>,
    /// What the file says that is allowed and probably not meant, in the
    /// order of the file (`docs/config.md`, "Validation").
    pub warnings: Vec<ConfigError>,
}

impl Config {
    /// The interface of the VRF that bgpfcd is of, which the neighbors' sockets are bound
    /// to.
    #[must_use]
    pub fn device(&self) -> Option<&str> {
        self.vrf.as_ref().map(|v| v.name.as_str())
    }

    /// The interface of the VRF that the neighbor `n` is in, if that is not the default one.
    #[must_use]
    pub fn device_of<'a>(&'a self, n: &'a Neighbor) -> Option<&'a str> {
        if self.bird.is_none() {
            // One in the VPN is not in the VRF.
            return self.device().filter(|_| !n.is_in_vpn());
        }
        n.also.iter().find_map(|a| match a {
            Also::Vrf(name) => Some(&**name),
            _ => None,
        })
    }

    /// The interface of the VRF that BFD is for: that of the first neighbor that has it, as all
    /// have to be of one.
    #[must_use]
    pub fn device_of_bfd(&self) -> Option<&str> {
        if self.bird.is_none() {
            return self.device();
        }
        let mut all = self.neighbor_blocks().filter(|n| n.bfd.is_some());
        all.next().and_then(|n| self.device_of(n))
    }

    /// The prefix list called `name`.
    #[must_use]
    pub fn prefix_list(&self, name: &str) -> Option<&PrefixList> {
        self.prefix_lists.iter().find(|p| p.name == name)
    }

    /// The set of communities of `kind` called `name`.
    #[must_use]
    pub fn community_set(&self, kind: CommunityKind, name: &str) -> Option<&CommunitySet> {
        self.community_sets
            .iter()
            .find(|s| s.kind == kind && s.name == name)
    }

    /// The `tcp-ao` key chain called `name`.
    #[must_use]
    pub fn ao_chain(&self, name: &str) -> Option<&AoChain> {
        self.ao_chains.iter().find(|c| c.name == name)
    }

    /// Whether there is a policy called `name`, or a filter of a file in BIRD's language.
    #[must_use]
    pub fn has_policy(&self, name: &str) -> bool {
        self.policy(name).is_some() || self.filtering(name).is_some()
    }

    /// The filters called `name` of a file in BIRD's language.
    #[must_use]
    pub fn filtering(&self, name: &str) -> Option<&crate::bird::Filtering> {
        let bird = self.bird.as_ref()?;
        bird.filterings.iter().find(|f| f.name == name)
    }

    /// The policy called `name`.
    #[must_use]
    pub fn policy(&self, name: &str) -> Option<&Policy> {
        self.policies.iter().find(|p| p.name == name)
    }

    /// The policies of the routes of our own, with the statement that names
    /// each.
    pub fn own_policies(&self) -> impl Iterator<Item = (&'static str, Pos, &str)> {
        let originate = (self.originate.as_ref())
            .and_then(|o| Some(("originate", o.pos, o.policy.as_deref()?)));
        let redistribute =
            (self.redistribute.as_ref()).map(|r| ("redistribute kernel", r.pos, r.policy.as_str()));
        originate.into_iter().chain(redistribute)
    }

    /// The AS that neighbors outside our confederation know us by: its
    /// identifier, or `local-as` where there is none (RFC 5065 §4).
    #[must_use]
    pub fn outside_as(&self) -> Asn {
        (self.confederation.as_ref()).map_or(self.local_as, |c| c.identifier)
    }

    /// The filters that `n` is asked to put on what it sends us, by family (RFC
    /// 5292): those of its families that the prefix list has entries of.
    #[must_use]
    pub fn filters(&self, n: &Neighbor) -> Vec<(AddressFamily, Vec<orf::PrefixEntry>)> {
        let list = n
            .orf_prefix
            .send
            .as_deref()
            .and_then(|l| self.prefix_list(l));
        let Some(list) = list else {
            return Vec::new();
        };
        let of = |family: AddressFamily| {
            let entries = list.entries.iter().filter(|e| e.prefix.family() == family);
            // Every entry permits, so their order is of no matter.
            (entries.zip(1..))
                .map(|(e, i)| e.filter(5 * i))
                .collect::<Vec<_>>()
        };
        (n.families.iter())
            .map(|f| (*f, of(*f)))
            .filter(|(_, entries)| !entries.is_empty())
            .collect()
    }

    /// What kind of a neighbor `n` is.
    #[must_use]
    pub fn kind(&self, n: &Neighbor) -> PeerKind {
        let member = |c: &Confederation| c.members.contains(&n.remote_as);
        if n.remote_as == self.local_as {
            PeerKind::Internal
        } else if self.confederation.as_ref().is_some_and(member) {
            PeerKind::Confederation
        } else {
            PeerKind::External
        }
    }

    /// What this router is to `n` as a route reflector (RFC 4456 §6).
    /// `None` for an external neighbor, and for every one where no
    /// neighbor is a `route-reflector-client`: then this is no reflector.
    #[must_use]
    pub fn reflector(&self, n: &Neighbor) -> Option<Reflector> {
        if n.remote_as != self.local_as {
            return None;
        }
        self.reflector_if(self.has_clients(), n)
    }

    /// Whether some neighbor is a `route-reflector-client`: of `dynamic-neighbors` too, whether
    /// there is one now or not, so that the first one changes nothing for the others.
    ///
    /// Time: O(n), n the neighbors.
    pub(crate) fn has_clients(&self) -> bool {
        self.neighbor_blocks().any(|n| n.client == Client::Yes)
    }

    /// [`Config::reflector`], where `any` is [`Config::has_clients`].
    pub(crate) fn reflector_if(&self, any: bool, n: &Neighbor) -> Option<Reflector> {
        (any && n.remote_as == self.local_as).then(|| Reflector {
            cluster_id: (n.also.iter())
                .find_map(|a| match a {
                    Also::Cluster(id) => Some(*id),
                    _ => None,
                })
                .or(self.cluster_id)
                .unwrap_or(self.router_id.into()),
            client: n.client == Client::Yes,
            client_to_client: self.client_to_client,
        })
    }

    /// Whether the BFD session of `n` is a multihop one: as its `bfd` says,
    /// or else for a neighbor that may be further away than one hop, an
    /// internal one and one with `multihop` or a `ttl-security` above 1.
    // NOTE(interop): FRR and BIRD choose the same way; both ends have to,
    // as the two kinds have different ports (RFC 5883 §5).
    #[must_use]
    pub fn bfd_multihop(&self, n: &Neighbor) -> bool {
        n.bfd.as_ref().and_then(|b| b.multihop).unwrap_or_else(|| {
            n.remote_as == self.local_as
                || n.multihop.is_some()
                || n.ttl_security.is_some_and(|hops| hops.get() > 1)
        })
    }

    /// The neighbor at `addr`.
    #[must_use]
    pub fn neighbor(&self, addr: IpAddr) -> Option<&Neighbor> {
        self.neighbors.iter().find(|n| n.addr == addr)
    }

    /// What BIRD's commands know the neighbors by: their `name`, or `bgp1`, `bgp2` and so
    /// on in the order they stand in the file, as BIRD names a protocol without a name. One
    /// from a `dynamic-neighbors` is named after its address, `dyn_192_0_2_1`.
    ///
    /// Time: O(n), n the neighbors.
    #[must_use]
    pub fn protocol_names(&self) -> Vec<(IpAddr, String)> {
        let given: BTreeSet<&str> = (self.neighbors.iter())
            .filter_map(|n| n.name.as_deref())
            .collect();
        let mut free = (1u64..).map(|n| format!("bgp{n}"));
        let name = |n: &Neighbor| match (&n.name, n.range) {
            (Some(name), _) => name.clone(),
            (None, Some(_)) => {
                let addr = n.addr.to_string().replace(['.', ':', '%'], "_");
                format!("dyn_{addr}")
            }
            // invariant: more numbers than names are given.
            (None, None) => free
                .find(|n| !given.contains(n.as_str()))
                .unwrap_or_default(),
        };
        let names: Vec<String> = self.neighbors.iter().map(name).collect();
        self.neighbors.iter().map(|n| n.addr).zip(names).collect()
    }

    /// Every `neighbor`, and what each `dynamic-neighbors` says of those it
    /// is for ([`DynamicNeighbors::neighbor`]).
    pub fn neighbor_blocks(&self) -> impl Iterator<Item = &Neighbor> {
        (self.neighbors.iter()).chain(self.dynamic.iter().map(|d| &d.neighbor))
    }

    /// The `dynamic-neighbors` block for `addr`: of those whose range it is
    /// in, the one with the longest prefix. `None` where there is none, for
    /// an address with a `neighbor` block of its own, and for one no
    /// session can be with.
    #[must_use]
    pub fn dynamic_for(&self, addr: IpAddr) -> Option<&DynamicNeighbors> {
        if self.neighbor(addr).is_some_and(|n| n.range.is_none())
            || crate::validate::neighbor_address_problem(addr).is_some()
        {
            return None;
        }
        (self.dynamic.iter())
            .filter(|d| d.prefix.covers(addr) && d.neighbor.local_address != Some(addr))
            .max_by_key(|d| d.prefix.prefix_len())
    }

    /// Take over the dynamic neighbors of `running`, the configuration this
    /// one replaces, as this one has them; those it has no block for are
    /// left out.
    pub fn adopt_dynamic(&mut self, running: &Config) {
        for n in running.neighbors.iter().filter(|n| n.range.is_some()) {
            if let Some(d) = self.dynamic_for(n.addr) {
                let mut its = d.at(n.addr);
                its.name = n.name.clone().filter(|_| d.names.is_some());
                self.neighbors.push(its);
            }
        }
    }
}

/// A route reflector's side of a session with an internal neighbor (RFC
/// 4456 §6): [`Config::reflector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reflector {
    /// The `CLUSTER_ID` it adds to the routes it reflects (RFC 4456 §8).
    pub cluster_id: ClusterId,
    /// The neighbor is one of its clients.
    pub client: bool,
    /// It reflects the routes of its clients to one another.
    pub client_to_client: bool,
}

/// Whether kernel routes are written or only logged (README, "FIB dry-run").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FibMode {
    /// Compute and log every change, write nothing. The default.
    DryRun,
    /// Apply changes to the kernel.
    Install,
}

impl std::fmt::Display for FibMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FibMode::DryRun => "dry-run",
            FibMode::Install => "install",
        })
    }
}

/// The `flowspec` block: whether the kernel filters traffic as the flow
/// specifications of neighbors say (RFC 8955).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flowspec {
    /// `install yes`: they are enforced, not only chosen and handed on.
    pub install: bool,
    /// `maximum-rules`: how many at most.
    pub maximum_rules: u32,
}

impl Default for Flowspec {
    fn default() -> Flowspec {
        Flowspec {
            install: false,
            maximum_rules: 1000,
        }
    }
}

/// The `convergence` block: when a start is over, and what is done then and
/// before a stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Convergence {
    /// `startup-wait`: how long neighbors are waited for, in seconds.
    pub startup_wait: u32,
    /// `on-converged`: a program to run once BGP has converged.
    pub on_converged: Option<PathBuf>,
    /// `ready converged`: systemd is told that bgpfcd is ready only then.
    pub ready_when_converged: bool,
    /// `on-stopping`: a program to run before anything is taken down.
    pub on_stopping: Option<PathBuf>,
    /// `stop-wait`: how long the IGP is given after it, in seconds.
    pub stop_wait: u32,
    /// `drain`: how long the external sessions are drained before they close
    /// (RFC 8326), in seconds.
    pub drain: u32,
}

impl Default for Convergence {
    fn default() -> Convergence {
        Convergence {
            startup_wait: 180,
            on_converged: None,
            ready_when_converged: false,
            on_stopping: None,
            stop_wait: 10,
            drain: 0,
        }
    }
}

/// The `mrt` block: files in the format of RFC 6396.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mrt {
    /// `table`: the Adj-RIBs-In, whole, every so often.
    pub table: Option<MrtFile>,
    /// `updates`: the messages received and the changes of state, as they
    /// come.
    pub updates: Option<MrtFile>,
    /// The neighbors, or the ranges of them, of which not everything goes there: `mrtdump` in
    /// BIRD's language.
    pub only: Vec<(Prefix, Dumps)>,
    /// Their records have seconds and no microseconds, as BIRD's.
    pub whole_seconds: bool,
}

/// What of a neighbor goes into the files of updates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dumps {
    /// The changes of its state.
    pub states: bool,
    /// The messages it sends.
    pub messages: bool,
}

/// A file of the `mrt` block, one for each period of time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MrtFile {
    /// Its name, with the conversions of `strftime(3)` that
    /// `docs/config.md` lists.
    pub name: String,
    /// `interval` or `rotate`: how many seconds each file is for, counted
    /// from midnight, UTC.
    pub period: u32,
}

/// The `rotate` of an `updates` that has none, in seconds.
pub const DEFAULT_MRT_ROTATE: u32 = 900;

/// `bmp-station NAME { ... }`: a station that bgpfcd connects to and tells
/// of its sessions and routes (RFC 7854).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BmpStation {
    /// Its name, for the log and `show bmp`.
    pub name: String,
    /// Where it listens. There is no default port: RFC 7854 §3.2 leaves it
    /// to the configuration.
    pub address: SocketAddr,
    /// The tables it is told of, sorted, each once.
    pub monitor: Vec<BmpView>,
    /// Seconds between Statistics Reports; 0 for none.
    pub statistics_interval: u32,
}

/// A table that a monitoring station can be told of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BmpView {
    /// `pre-policy`: the Adj-RIBs-In as received (RFC 7854 §5).
    PrePolicy,
    /// `post-policy`: the Adj-RIBs-In as import policy left them (RFC 7854
    /// §5).
    PostPolicy,
    /// `adj-rib-out`: what the neighbors were sent (RFC 8671 §5.1).
    AdjRibOut,
    /// `loc-rib`: the routes chosen (RFC 9069).
    LocRib,
}

impl std::fmt::Display for BmpView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            BmpView::PrePolicy => "pre-policy",
            BmpView::PostPolicy => "post-policy",
            BmpView::AdjRibOut => "adj-rib-out",
            BmpView::LocRib => "loc-rib",
        })
    }
}

/// `mpls { labels FIRST LAST; }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mpls {
    /// The first label.
    pub first: Label,
    /// The last one.
    pub last: Label,
    /// `srgb FIRST LAST`: the labels for prefixes that bring an index (RFC 8669 §4.1).
    pub srgb: Option<(Label, Label)>,
}

/// `srv6 { ... }`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Srv6 {
    /// `sid ADDRESS interface NAME`: our SID, and the interface its route is on.
    pub sid: Option<(Ipv6Addr, String)>,
}

/// `vrf NAME`: the VRF that bgpfcd is of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vrf {
    /// The name of its interface.
    pub name: String,
    /// Its block: what it has in the VPN that it is part of.
    pub vpn: Option<VrfVpn>,
}

/// The block of `vrf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrfVpn {
    /// `rd`: the Route Distinguisher of its routes (RFC 4364 §4.2).
    pub rd: RouteDistinguisher,
    /// `import-target`: which routes it takes (RFC 4364 §4.3.1).
    pub import: Vec<RouteTarget>,
    /// `export-target`: what its routes have.
    pub export: Vec<RouteTarget>,
    /// `label` or `sid`.
    pub service: VpnService,
    /// `next-hop`: our address in the VPN; `None` for that of the session.
    pub next_hop: Option<IpAddr>,
}

/// What the routers of the VPN put packets for the VRF into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpnService {
    /// This label.
    Label(Label),
    /// An IPv6 header to this SID (RFC 9252).
    Sid(Ipv6Addr),
}

/// The `statistics-interval` of a station that has none, in seconds.
pub const DEFAULT_BMP_STATISTICS: u32 = 300;

/// The `fib` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fib {
    /// `mode`.
    pub mode: FibMode,
    /// `table`: the rtnetlink table id (`main` is 254, `<linux/rtnetlink.h>`).
    pub table: u32,
    /// `protocol`: the rtnetlink protocol number our routes carry
    /// (`RTPROT_BGP`, 186, by default).
    pub protocol: u8,
    /// The metric that they have there: 20, or `metric` of BIRD's `kernel` protocol.
    pub metric: u32,
    /// `persist` of that: they stay when bgpfcd stops.
    pub persist: bool,
}

impl Fib {
    /// The metric of the routes in the kernel.
    ///
    /// NOTE(interop): FRR's zebra gives its routes 20 too.
    pub const DEFAULT_METRIC: u32 = 20;
}

impl Default for Fib {
    fn default() -> Self {
        Fib {
            mode: FibMode::DryRun,
            table: 254,
            protocol: 186,
            metric: Fib::DEFAULT_METRIC,
            persist: false,
        }
    }
}

/// The `control` block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Control {
    /// `socket`: the Unix socket `bgpfcctl` talks to.
    pub socket: Option<PathBuf>,
    /// `bird-socket`: the Unix socket `birdc` talks to.
    pub bird_socket: Option<PathBuf>,
    /// `http { ... }`, when the HTTP API is enabled.
    pub http: Option<Http>,
}

/// The `control { http { ... } }` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http {
    /// `listen`: always a loopback address.
    pub listen: SocketAddr,
    /// `writes`: whether write endpoints are enabled.
    pub writes: bool,
    /// `token-file`: when set, every request needs the bearer token.
    pub token_file: Option<PathBuf>,
}

/// How routes get their RFC 6811 origin validation state, and what that
/// state does: the `rpki` block.
///
/// The durations are whole seconds. Every field has its default when the
/// block leaves it out, and the defaults of the RTR client's settings are
/// those of the RTR client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rpki {
    /// `mode`: required in the block.
    pub mode: RpkiMode,
    /// `enforcement`: what a route's validation state does to its use
    /// beyond what policy does with it; [`Rpki::DEFAULT_ENFORCEMENT`]
    /// unless given. RFC 6811 §2 lets a route leave the decision process
    /// for its state only when "explicitly configured to do so": the
    /// documented meaning of `mode external` includes the default, and
    /// with `mode disabled` only a state import policy sets is acted on.
    pub enforcement: Enforcement,
    /// `startup`: what a route not validated yet, `disabled`, does while
    /// validation waits for its first full set of VRPs;
    /// [`Rpki::DEFAULT_STARTUP`] unless given. RFC 6811 §2 lets a route
    /// leave the decision process for its state only when "explicitly
    /// configured to do so": [`Startup::Hold`] is that configuration.
    /// With [`RpkiMode::Disabled`] no data comes, so it holds nothing.
    pub startup: Startup,
    /// `aspa`: whether the `AS_PATH` of each route from a neighbor with a
    /// `role` is verified against the ASPA records of the cache, and what
    /// an Invalid one does to the route's use
    /// (draft-ietf-sidrops-aspa-verification-29). [`AspaMode::Off`] unless
    /// given: the drafts are not RFCs (issue #28).
    pub aspa: AspaMode,
    /// VRPs of the file's own, sorted, beside those of a cache: the `static` protocols of
    /// a `roa4` or `roa6` channel in BIRD's language.
    pub own: Vec<Vrp>,
    /// ASPA records of the file's own, likewise, by customer.
    pub own_aspas: Vec<Aspa>,
    /// `cache` statements in file order: the router's cache list
    /// (RFC 8210 §10). At least one in [`RpkiMode::External`], none in
    /// [`RpkiMode::Sidecar`].
    pub caches: Vec<RpkiCache>,
    /// `sidecar { ... }`: the Routinator bgpfcd runs and supervises, used
    /// in [`RpkiMode::Sidecar`] only. Always present: the defaults where
    /// the block is not written.
    pub sidecar: RpkiSidecar,
    /// `version`: the RTR protocol version offered first, 0, 1 or 2
    /// (RFC 8210 §7, draft-ietf-sidrops-8210bis-32 §7). It falls back to
    /// the one below for a cache that does not speak it; `version 0` is for
    /// a cache that mishandles version 1. Unless given, 1, or 2 where
    /// `aspa` verifies paths: only version 2 carries ASPA records.
    pub version: u8,
    /// `connect-timeout`: the longest a connection attempt may take.
    pub connect_timeout: Duration,
    /// `response-timeout`: the longest the cache may take to start
    /// answering a query, and between two PDUs of an answer.
    pub response_timeout: Duration,
    /// `reply-timeout`: the longest a whole answer may take, from the
    /// query to its End of Data.
    pub reply_timeout: Duration,
    /// `refresh` and `retry` of BIRD's language, in seconds, each with `keep`.
    pub polls: [Option<(u32, bool)>; 2],
    /// `ignore max length` of BIRD's language: the VRPs of caches count for routes of any length.
    pub any_length: bool,
    /// `max-expire`: the longest VRPs that cannot be refreshed are kept.
    /// The cache's Expire Interval applies when it is shorter (RFC 8210
    /// §6), so this can only shorten it; between [`Rpki::MIN_EXPIRE`] and
    /// [`Rpki::MAX_EXPIRE`].
    pub max_expire: Duration,
    /// `max-vrps`: the most VRPs an answer may leave the router holding.
    pub max_vrps: u32,
    /// `backoff MIN MAX`: the delay before the first reconnect after a
    /// failure, doubling with each failure in a row up to the second.
    /// [`Rpki::default_backoff`] of the mode unless given.
    pub backoff_min: Duration,
    /// The longest reconnect delay.
    pub backoff_max: Duration,
    /// `tcp-keepalive [idle N] [interval N] [count N]`: how the kernel
    /// probes an idle connection to a cache, which bgpfcd sets on every one
    /// (RFC 8210 §9); [`RpkiKeepalive::DEFAULT`] where not given.
    pub tcp_keepalive: RpkiKeepalive,
}

impl Rpki {
    /// The `enforcement` of a file that writes none: Invalid routes are
    /// held and not used (issue #61: "Default policy: drop Invalid"; RFC
    /// 6811 §5: "rejecting all "invalid" routes"). RFC 8481 §5 would
    /// apply none ("Absent specific operator configuration, policy MUST
    /// NOT be applied"); `enforcement off` gives that.
    pub const DEFAULT_ENFORCEMENT: Enforcement = Enforcement::DropInvalid;
    /// The `startup` of a file that writes none: routes not validated yet
    /// are used as received until the first full set validates them. RFC
    /// 6811 §2: no route leaves the decision process for its state
    /// "unless explicitly configured to do so", and holding them would
    /// withdraw the whole table for as long as the cache takes, minutes
    /// with a cold sidecar.
    pub const DEFAULT_STARTUP: Startup = Startup::Accept;
    /// The rpki-rtr port (RFC 8210 §9, RFC 6810 §7).
    pub const DEFAULT_PORT: u16 = 323;
    /// The default `connect-timeout`.
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    /// The default `response-timeout`.
    pub const DEFAULT_RESPONSE_TIMEOUT: Duration = Duration::from_mins(1);
    /// The default `reply-timeout`.
    pub const DEFAULT_REPLY_TIMEOUT: Duration = Duration::from_mins(30);
    /// The shortest `max-expire`: RFC 8210 §6, Expire Interval, "Minimum
    /// allowed value: 600 seconds".
    pub const MIN_EXPIRE: Duration = Duration::from_mins(10);
    /// The longest `max-expire`, and the default, which leaves the cache's
    /// Expire Interval alone: RFC 8210 §6, "Maximum allowed value: 172800
    /// seconds".
    pub const MAX_EXPIRE: Duration = Duration::from_hours(48);
    /// The default `max-vrps`.
    pub const DEFAULT_MAX_VRPS: u32 = 4_000_000;
    /// The default first reconnect delay.
    pub const DEFAULT_BACKOFF_MIN: Duration = Duration::from_secs(1);
    /// The default longest reconnect delay: the default Retry Interval of
    /// RFC 8210 §6.
    pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_mins(10);
    /// The longest reconnect delay that may be configured: the largest
    /// Retry Interval RFC 8210 §6 allows a cache to ask for, "Maximum
    /// allowed value: 7200 seconds".
    pub const MAX_BACKOFF: Duration = Duration::from_hours(2);
    /// The default longest reconnect delay with [`RpkiMode::Sidecar`].
    /// Routinator opens its RTR listener only once its first validation
    /// run has ended, minutes after it starts from a cold cache; with the
    /// 600 s of [`Rpki::DEFAULT_BACKOFF_MAX`] the client could then wait
    /// up to about 15 minutes more, with this cap about 45 s. The cache is
    /// the router's own child on loopback, so the attempts cost a SYN and
    /// a RST each. RFC 8210 §6 asks a router not to retry sooner than the
    /// Retry Interval; the default `backoff` already departs from that.
    pub const SIDECAR_BACKOFF_MAX: Duration = Duration::from_secs(30);

    /// The reconnect back-off, `(MIN, MAX)`, of a block in `mode` that
    /// writes no `backoff`.
    #[must_use]
    pub const fn default_backoff(mode: RpkiMode) -> (Duration, Duration) {
        match mode {
            RpkiMode::Disabled | RpkiMode::External => {
                (Rpki::DEFAULT_BACKOFF_MIN, Rpki::DEFAULT_BACKOFF_MAX)
            }
            RpkiMode::Sidecar => (Rpki::DEFAULT_BACKOFF_MIN, Rpki::SIDECAR_BACKOFF_MAX),
        }
    }

    /// What a block that states only `mode` runs with: every other
    /// setting at its default, the back-off that of the mode.
    #[must_use]
    pub fn defaults(mode: RpkiMode) -> Rpki {
        let (backoff_min, backoff_max) = Rpki::default_backoff(mode);
        Rpki {
            mode,
            enforcement: Rpki::DEFAULT_ENFORCEMENT,
            startup: Rpki::DEFAULT_STARTUP,
            aspa: AspaMode::Off,
            own: Vec::new(),
            own_aspas: Vec::new(),
            caches: Vec::new(),
            sidecar: RpkiSidecar::default(),
            version: 1,
            polls: [None; 2],
            any_length: false,
            connect_timeout: Rpki::DEFAULT_CONNECT_TIMEOUT,
            response_timeout: Rpki::DEFAULT_RESPONSE_TIMEOUT,
            reply_timeout: Rpki::DEFAULT_REPLY_TIMEOUT,
            max_expire: Rpki::MAX_EXPIRE,
            max_vrps: Rpki::DEFAULT_MAX_VRPS,
            backoff_min,
            backoff_max,
            tcp_keepalive: RpkiKeepalive::DEFAULT,
        }
    }

    /// What a file without an `rpki` block runs: the one place that
    /// decides it (issues #60, #72). Validation is off, as with `rpki {
    /// mode disabled; }`, so that a file that never asked for origin
    /// validation needs no validator on the host (issue #26: the daemon
    /// "must work without Routinator present"), and no route leaves route
    /// selection for its state without configuration (RFC 6811 §2).
    /// `rpki { mode sidecar; }` is the one line that turns it on with
    /// Routinator run by bgpfcd. Whether a file without the block should
    /// run the sidecar instead is the maintainer's decision; changing it
    /// here changes it everywhere.
    #[must_use]
    pub fn implicit() -> Rpki {
        Rpki::defaults(RpkiMode::Disabled)
    }
}

impl Rpki {
    /// Whether the file's own VRPs and ASPA records are those of `other`.
    #[must_use]
    pub fn same_records(&self, other: &Rpki) -> bool {
        self.own == other.own && self.own_aspas == other.own_aspas
    }

    /// Whether `other` asks the RTR client and the sidecar for what
    /// `self` does: every setting of the client the same, the same caches
    /// in the same order with the same preferences, each host however it
    /// is spelled (see [`RpkiCache::is_at`]), and the same sidecar
    /// settings (see [`RpkiSidecar::same_as`]). A reload leaves the RTR
    /// client and the sidecar alone unless this is false. Neither the
    /// `enforcement`, the `startup`, the `aspa` nor the `tcp-keepalive` is
    /// compared, but turning `aspa` on or off mostly changes the `version`,
    /// which is.
    #[must_use]
    pub fn same_as(&self, other: &Rpki) -> bool {
        // Destructured, so that a new setting cannot be left out.
        let Rpki {
            mode,
            // Not the client's: what the state does is the RIB's business,
            // and the VRPs, the sessions with the caches and the states
            // they give the routes are the same whatever it is. A change
            // to it alone re-judges the routes; restarting the client for
            // it would reload every cache for nothing.
            enforcement: _,
            // Nor is this: it acts on the routes while the client has no
            // data, which the client neither knows nor changes.
            startup: _,
            // Nor these: they are put beside what the client has.
            own: _,
            own_aspas: _,
            // Nor this: the client asks for the records by `version`, and
            // what they do to the routes is the RIB's business.
            aspa: _,
            // Nor this: bgpfcd sets it on the client's connections, the
            // one in use included, without a new client, which would load
            // every VRP afresh for a socket option.
            tcp_keepalive: _,
            caches,
            sidecar,
            version,
            polls,
            any_length,
            connect_timeout,
            response_timeout,
            reply_timeout,
            max_expire,
            max_vrps,
            backoff_min,
            backoff_max,
        } = self;
        *mode == other.mode
            && caches.len() == other.caches.len()
            && caches.iter().zip(&other.caches).all(|(a, b)| {
                let how = |c: &RpkiCache| (c.preference, c.local, c.password.clone());
                how(a) == how(b) && a.is_at(&b.host, b.port)
            })
            && sidecar.same_as(&other.sidecar)
            && *version == other.version
            && *polls == other.polls
            && *any_length == other.any_length
            && *connect_timeout == other.connect_timeout
            && *response_timeout == other.response_timeout
            && *reply_timeout == other.reply_timeout
            && *max_expire == other.max_expire
            && *max_vrps == other.max_vrps
            && *backoff_min == other.backoff_min
            && *backoff_max == other.backoff_max
    }
}

impl Default for Rpki {
    /// No `rpki` block: [`Rpki::implicit`].
    fn default() -> Rpki {
        Rpki::implicit()
    }
}

/// Where VRPs come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpkiMode {
    /// No origin validation: every route's state is `disabled`.
    Disabled,
    /// VRPs from the configured RTR caches (RFC 8210).
    External,
    /// VRPs from Routinator, which bgpfcd runs and supervises as set by
    /// the `sidecar` block, over RTR on loopback (issues #26, #70-#72).
    Sidecar,
}

impl std::fmt::Display for RpkiMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RpkiMode::Disabled => "disabled",
            RpkiMode::External => "external",
            RpkiMode::Sidecar => "sidecar",
        })
    }
}

/// The `sidecar` block of `rpki`: Routinator, run and supervised by
/// bgpfcd, serving RTR to bgpfcd's own client on loopback (issues #26,
/// #70-#72). bgpfcd turns it into the settings of the `bgpfc-sidecar`
/// crate, whose defaults and bounds these are, and checks there what is
/// Routinator's business: TAL names, the ARIN agreement, and the options
/// the escape hatches may not carry.
///
/// The durations are whole seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpkiSidecar {
    /// The `sidecar` statement, or the `mode sidecar` statement when there
    /// is no block; `None` when neither is written, as in
    /// [`Rpki::implicit`]. For the errors bgpfcd finds in the block (see
    /// [`parse_str_with`](crate::parse_str_with)). Not compared by
    /// [`RpkiSidecar::same_as`].
    pub pos: Option<Pos>,
    /// `binary`: the Routinator executable, an absolute path; bgpfcd never
    /// searches `PATH` for it (issue #70).
    pub binary: PathBuf,
    /// `repository-dir`: Routinator's cache of RPKI data, an absolute
    /// path.
    pub repository_dir: PathBuf,
    /// `rtr-listen ADDR [port N]`: where Routinator serves RTR, a loopback
    /// address (issue #71; RFC 8210 §9), on a port of
    /// [`RpkiSidecar::MIN_RTR_PORT`] or above, or 0 for one picked when the
    /// sidecar starts.
    pub rtr_listen: SocketAddr,
    /// `rir-tals`: whether the production TALs of the five RIRs are used
    /// (ARIN's only with `accept_arin_rpa`).
    pub rir_tals: bool,
    /// `tals`: further TALs Routinator bundles, by name.
    pub tals: Vec<String>,
    /// `extra-tals-dir`: a directory of more `.tal` files, an absolute
    /// path.
    pub extra_tals_dir: Option<PathBuf>,
    /// `accept-arin-rpa`: whether the operator accepts ARIN's Relying
    /// Party Agreement, without which ARIN's TAL is not used.
    pub accept_arin_rpa: bool,
    /// `refresh`: the time between Routinator's validation runs, which it
    /// also announces as the Refresh Interval (RFC 8210 §6).
    pub refresh: Duration,
    /// `config-file`: a Routinator config file, an absolute path, which
    /// bgpfcd passes on and does not read.
    pub config_file: Option<PathBuf>,
    /// `global-args`: escape hatch (issue #72), options passed verbatim
    /// before Routinator's `server` command.
    pub global_args: Vec<String>,
    /// `server-args`: escape hatch (issue #72), options passed verbatim
    /// after it.
    pub server_args: Vec<String>,
    /// `restart-backoff INITIAL CAP`: the delay before restarting a
    /// Routinator that failed, doubling with each failure in a row up to
    /// the cap.
    pub restart_initial: Duration,
    /// The longest restart delay.
    pub restart_cap: Duration,
    /// `stable-after`: how long Routinator must run before a failure no
    /// longer counts as one in a row.
    pub stable_after: Duration,
    /// `stop-timeout`: how long Routinator may take to stop after
    /// `SIGTERM` before it is killed.
    pub stop_timeout: Duration,
    /// `failure-threshold`: the failures in a row after which the sidecar
    /// is reported as failed.
    pub failure_threshold: u32,
}

impl RpkiSidecar {
    /// The default `binary`, where Routinator's own packages install it.
    pub const DEFAULT_BINARY: &str = "/usr/bin/routinator";
    /// The default `repository-dir`, under the service's state directory
    /// (`contrib/bgpfcd.service`).
    pub const DEFAULT_REPOSITORY_DIR: &str = "/var/lib/bgpfc/rpki";
    /// The default `rtr-listen`: `127.0.0.1`, with a port picked when the
    /// sidecar starts.
    pub const DEFAULT_RTR_LISTEN: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    /// The lowest `rtr-listen` port but 0: Routinator runs without
    /// capabilities, so it cannot bind a port below it on a host that
    /// keeps them privileged.
    pub const MIN_RTR_PORT: u16 = 1024;
    /// The default `refresh`, Routinator's own.
    pub const DEFAULT_REFRESH: Duration = Duration::from_mins(10);
    /// The longest `refresh`: RFC 8210 §6 wants the Expire Interval larger
    /// than the Refresh Interval, and Routinator's is 7200 s.
    pub const MAX_REFRESH: Duration = Duration::from_secs(7_199);
    /// The default first restart delay.
    pub const DEFAULT_RESTART_INITIAL: Duration = Duration::from_secs(1);
    /// The default longest restart delay.
    pub const DEFAULT_RESTART_CAP: Duration = Duration::from_mins(5);
    /// The longest restart delay that may be configured, either bound.
    pub const MAX_RESTART_BACKOFF: Duration = Duration::from_hours(1);
    /// The default `stable-after`.
    pub const DEFAULT_STABLE_AFTER: Duration = Duration::from_mins(5);
    /// The longest `stable-after`.
    pub const MAX_STABLE_AFTER: Duration = Duration::from_hours(24);
    /// The default `stop-timeout`.
    pub const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(10);
    /// The longest `stop-timeout`.
    pub const MAX_STOP_TIMEOUT: Duration = Duration::from_hours(1);
    /// The default `failure-threshold`.
    pub const DEFAULT_FAILURE_THRESHOLD: u32 = 5;

    /// Whether `other` runs Routinator as `self` does: every setting the
    /// same, wherever the block is. A reload restarts the sidecar only
    /// when this is false.
    #[must_use]
    pub fn same_as(&self, other: &RpkiSidecar) -> bool {
        // Destructured, so that a new setting cannot be left out.
        let RpkiSidecar {
            pos: _,
            binary,
            repository_dir,
            rtr_listen,
            rir_tals,
            tals,
            extra_tals_dir,
            accept_arin_rpa,
            refresh,
            config_file,
            global_args,
            server_args,
            restart_initial,
            restart_cap,
            stable_after,
            stop_timeout,
            failure_threshold,
        } = self;
        *binary == other.binary
            && *repository_dir == other.repository_dir
            && *rtr_listen == other.rtr_listen
            && *rir_tals == other.rir_tals
            && *tals == other.tals
            && *extra_tals_dir == other.extra_tals_dir
            && *accept_arin_rpa == other.accept_arin_rpa
            && *refresh == other.refresh
            && *config_file == other.config_file
            && *global_args == other.global_args
            && *server_args == other.server_args
            && *restart_initial == other.restart_initial
            && *restart_cap == other.restart_cap
            && *stable_after == other.stable_after
            && *stop_timeout == other.stop_timeout
            && *failure_threshold == other.failure_threshold
    }
}

impl Default for RpkiSidecar {
    /// The `DEFAULT_*` settings, with no position.
    fn default() -> RpkiSidecar {
        RpkiSidecar {
            pos: None,
            binary: PathBuf::from(RpkiSidecar::DEFAULT_BINARY),
            repository_dir: PathBuf::from(RpkiSidecar::DEFAULT_REPOSITORY_DIR),
            rtr_listen: RpkiSidecar::DEFAULT_RTR_LISTEN,
            rir_tals: true,
            tals: Vec::new(),
            extra_tals_dir: None,
            accept_arin_rpa: false,
            refresh: RpkiSidecar::DEFAULT_REFRESH,
            config_file: None,
            global_args: Vec::new(),
            server_args: Vec::new(),
            restart_initial: RpkiSidecar::DEFAULT_RESTART_INITIAL,
            restart_cap: RpkiSidecar::DEFAULT_RESTART_CAP,
            stable_after: RpkiSidecar::DEFAULT_STABLE_AFTER,
            stop_timeout: RpkiSidecar::DEFAULT_STOP_TIMEOUT,
            failure_threshold: RpkiSidecar::DEFAULT_FAILURE_THRESHOLD,
        }
    }
}

/// The `tcp-keepalive` statement of `rpki`: how the kernel probes an idle
/// connection to a cache (`tcp(7)`: `TCP_KEEPIDLE`, `TCP_KEEPINTVL`,
/// `TCP_KEEPCNT`), which bgpfcd turns on for every connection, with `mode
/// external` and `mode sidecar` alike. RFC 8210 §9: "To reduce exposure to
/// dropped but non-terminated sessions, both caches and routers SHOULD
/// enable keep-alives when available in the chosen transport protocol."
///
/// In sync, a connection is idle between polls, which come every Refresh
/// Interval, an hour by default (RFC 8210 §6). Without probes, a cache that
/// vanished without closing the connection (a crash, a power loss, a
/// network that drops its packets) is noticed only when the next poll goes
/// unanswered, more than an hour on; meanwhile the client neither moves to
/// another cache (§10) nor hears the cache's Serial Notifies. The host's
/// own default would probe only after two hours of silence (RFC 1122
/// §4.2.3.6). The kernel drops a connection [`RpkiKeepalive::detection_time`]
/// after its last segment, two minutes with the defaults.
///
/// Keep-alive acts only on a connection with nothing in flight. While a
/// query is unanswered, the session's `response-timeout` finds a dead
/// cache instead. Whole seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpkiKeepalive {
    /// `idle`: how long nothing must arrive on the connection before the
    /// first probe (`TCP_KEEPIDLE`).
    pub idle: Duration,
    /// `interval`: how long to wait for an answer to a probe before the
    /// next (`TCP_KEEPINTVL`).
    pub interval: Duration,
    /// `count`: how many probes in a row may go unanswered before the
    /// kernel drops the connection (`TCP_KEEPCNT`).
    pub count: u32,
}

impl RpkiKeepalive {
    /// The `idle` of a file that sets none: what Routinator sets on its
    /// own end of each RTR connection by default (`--rtr-tcp-keepalive
    /// 60`), so both ends start probing after the same minute of silence.
    /// One small exchange a minute per connection costs nothing on the
    /// controlled network RFC 8210 §9 asks for.
    pub const DEFAULT_IDLE: Duration = Duration::from_mins(1);
    /// The `interval` of a file that sets none. With
    /// [`RpkiKeepalive::DEFAULT_COUNT`], the cache is declared gone after a
    /// minute of unanswered probes, so a loss of a few seconds on that
    /// network does not reset a session that would have lived on, and a
    /// reconnect, which costs the cache a Serial Query at least (§8.1),
    /// comes only for a cache that is really gone.
    pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(10);
    /// The `count` of a file that sets none.
    pub const DEFAULT_COUNT: u32 = 6;
    /// What a file that writes no `tcp-keepalive` runs with.
    pub const DEFAULT: RpkiKeepalive = RpkiKeepalive {
        idle: RpkiKeepalive::DEFAULT_IDLE,
        interval: RpkiKeepalive::DEFAULT_INTERVAL,
        count: RpkiKeepalive::DEFAULT_COUNT,
    };
    /// The longest `idle` the kernel takes: `MAX_TCP_KEEPIDLE`, 32767
    /// seconds, in the kernel's `include/net/tcp.h`. It refuses a longer
    /// one, and 0, with `EINVAL`.
    pub const MAX_IDLE: Duration = Duration::from_secs(32_767);
    /// The longest `interval` the kernel takes: `MAX_TCP_KEEPINTVL`, 32767
    /// seconds, in `include/net/tcp.h`.
    pub const MAX_INTERVAL: Duration = Duration::from_secs(32_767);
    /// The most probes the kernel takes: `MAX_TCP_KEEPCNT`, 127, in
    /// `include/net/tcp.h`.
    pub const MAX_COUNT: u32 = 127;

    /// The longest an idle connection to a cache that vanished stays open:
    /// the idle time, then every probe's interval.
    #[must_use]
    pub fn detection_time(&self) -> Duration {
        self.interval
            .saturating_mul(self.count)
            .saturating_add(self.idle)
    }
}

impl Default for RpkiKeepalive {
    /// [`RpkiKeepalive::DEFAULT`].
    fn default() -> RpkiKeepalive {
        RpkiKeepalive::DEFAULT
    }
}

impl std::fmt::Display for RpkiKeepalive {
    /// As the statement writes it: `idle 60 interval 10 count 6`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "idle {} interval {} count {}",
            self.idle.as_secs(),
            self.interval.as_secs(),
            self.count
        )
    }
}

/// A `cache` statement: one entry of the router's cache list (RFC 8210
/// §10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpkiCache {
    /// "The IP address or fully qualified domain name of the cache", as
    /// written.
    pub host: String,
    /// `port`: [`Rpki::DEFAULT_PORT`] unless given.
    pub port: u16,
    /// `preference`: "the lower the value, the more preferred"; 0 unless
    /// given.
    pub preference: u32,
    /// `local address` of BIRD's language: the address to connect from.
    pub local: Option<IpAddr>,
    /// `authentication md5` of it: what the connection is signed with (RFC 2385).
    pub password: Option<Key>,
}

impl RpkiCache {
    /// Whether `host` on `port` names this cache: the same port, and the
    /// same address however it is written (`2001:db8::1`,
    /// `2001:0db8::1`), or the same name in any case, with or without its
    /// final dot (RFC 4343 §3: a name lookup matches ASCII letters without
    /// regard to case). Two `cache` statements for one cache are an
    /// error, a reload that only respells a cache leaves the RTR client
    /// alone, and the control plane finds the cache the client uses by it.
    #[must_use]
    pub fn is_at(&self, host: &str, port: u16) -> bool {
        self.port == port && host_key(&self.host) == host_key(host)
    }
}

/// What tells hosts apart: an address in its canonical text form, or a
/// name in lower case without its final dot.
fn host_key(host: &str) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase(),
    }
}

impl std::fmt::Display for RpkiCache {
    /// `host:port`, with an IPv6 address in brackets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// A prefix with optional length bounds, as in a prefix list or a
/// `match prefix` clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixEntry {
    /// The prefix.
    pub prefix: Prefix,
    /// `ge N`: matched prefixes are at least this long. Without it, exactly
    /// the prefix's own length (unless `le` is given).
    pub ge: Option<u8>,
    /// `le N`: matched prefixes are at most this long.
    pub le: Option<u8>,
}

impl PrefixEntry {
    /// The entry as one of a filter for a neighbor, at `sequence` (RFC 5292 §2:
    /// "0 <= Length < Minlen <= Maxlen").
    fn filter(&self, sequence: u32) -> orf::PrefixEntry {
        let len = self.prefix.prefix_len();
        let most = if self.prefix.addr().is_ipv4() {
            32
        } else {
            128
        };
        // From the entry's own length on is a minimum that is unspecified.
        let min = self.ge.filter(|ge| *ge > len);
        let max = match (self.ge, self.le) {
            (_, Some(le)) => Some(le),
            (Some(_), None) if min.is_none() => Some(most),
            _ => None,
        };
        orf::PrefixEntry {
            sequence,
            permit: true,
            prefix: self.prefix,
            min: min.unwrap_or(0),
            // No longer than its own is its own.
            max: max.filter(|m| *m > len).unwrap_or(0),
        }
    }
}

/// A named list of prefixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixList {
    /// Where it is defined.
    pub pos: Pos,
    /// Its name.
    pub name: String,
    /// Its entries, in file order.
    pub entries: Vec<PrefixEntry>,
}

/// A named set of communities of one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunitySet {
    /// Where it is defined.
    pub pos: Pos,
    /// The kind; each has names of its own.
    pub kind: CommunityKind,
    /// Its name.
    pub name: String,
    /// Its entries, in file order.
    pub entries: Vec<CommunityPattern>,
}

/// A named, ordered list of terms (AGENTS.md §3, "Policy").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Where it is defined.
    pub pos: Pos,
    /// Its name.
    pub name: String,
    /// Its terms, in file order.
    pub terms: Vec<Term>,
}

/// One term: every match clause must hold, then the set actions apply,
/// then the action decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Term {
    /// Where it is defined.
    pub pos: Pos,
    /// Its name.
    pub name: String,
    /// `match` clauses, all of which must hold.
    pub matches: Vec<Match>,
    /// `set` actions, applied in order when the term matches.
    pub sets: Vec<SetAction>,
    /// What happens when the term matches.
    pub action: Action,
}

impl Term {
    /// The sets of communities the term names, in its clauses and actions.
    pub fn community_sets(&self) -> impl Iterator<Item = (CommunityKind, &str)> {
        let matched = self.matches.iter().filter_map(|m| match m {
            Match::CommunitySet(kind, name) => Some((*kind, name.as_str())),
            _ => None,
        });
        let filtered = self.sets.iter().filter_map(|s| match s {
            SetAction::FilterCommunities { kind, set, .. } => Some((*kind, set.as_str())),
            _ => None,
        });
        matched.chain(filtered)
    }
}

/// A `match` clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Match {
    /// `match prefix P [ge N] [le N]`.
    Prefix(PrefixEntry),
    /// `match prefix-list NAME`.
    PrefixList(String),
    /// `match as-path "REGEX"`: an AS-path regular expression over ASN
    /// tokens, compiled by the policy engine.
    AsPath(String),
    /// `match community C`.
    Community(Community),
    /// `match ext-community C`.
    ExtCommunity(ExtendedCommunity),
    /// `match large-community C`.
    LargeCommunity(LargeCommunity),
    /// `match community N:peer-as`: the first half, with the neighbor's AS as
    /// the other.
    PeerCommunity(u16),
    /// `match large-community A:B:peer-as`: the first two parts, with the
    /// neighbor's AS as the third.
    PeerLargeCommunity(u32, u32),
    /// `match community-set NAME`, or of another kind: any member of the set.
    CommunitySet(CommunityKind, String),
    /// `match origin igp|egp|incomplete`.
    Origin(Origin),
    /// `match neighbor ADDR`.
    Neighbor(IpAddr),
    /// `match attribute CODE`: a path attribute that is only passed on.
    Attribute(u8),
    /// `match as-path-length N`, or `ge N`, `le N` or both: the least and the
    /// most that the `AS_PATH` counts for in route selection.
    AsPathLength(u16, u16),
    /// `match rpki valid|invalid|not-found|disabled`: the route's origin
    /// validation state (RFC 6811 §3: "the ability to match and set the
    /// validation state of routes"), as
    /// [`RovState::satisfies`](bgpfc_rpki::RovState::satisfies) reads it:
    /// `not-found` holds for a route not validated (`disabled`) too.
    Rpki(RovState),
    /// `match bgpsec valid|not-valid|unverified|unsigned`: what came of checking
    /// the signatures of the path (RFC 8205 §5.1); `None` for one without.
    Bgpsec(Option<Verdict>),
    /// `match family NAME`.
    Family(AddressFamily),
}

/// How a `set ... community` action changes the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommunityOp {
    /// Add the listed values.
    Add,
    /// Remove the listed values.
    Remove,
    /// Replace the whole attribute with the listed values.
    Replace,
}

/// What `set aigp` makes of the accumulated IGP metric (RFC 7311 §3.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetAigp {
    /// `none`: the attribute goes.
    None,
    /// `kernel-metric`: the metric of the kernel's route that is announced.
    KernelMetric,
    /// A number.
    Value(u64),
}

/// A `set` action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetAction {
    /// `set local-pref N`.
    LocalPref(u32),
    /// `set med N`, or `None` for `set med none`, which removes the attribute
    /// (RFC 4271 §5.1.4).
    Med(Option<u32>),
    /// `set aigp`.
    Aigp(SetAigp),
    /// `set community add|remove|replace C...`.
    Community(CommunityOp, Vec<Community>),
    /// `set ext-community add|remove|replace C...`.
    ExtCommunity(CommunityOp, Vec<ExtendedCommunity>),
    /// `set large-community add|remove|replace C...`.
    LargeCommunity(CommunityOp, Vec<LargeCommunity>),
    /// `set community remove set NAME` or `keep set NAME`, or for another
    /// kind.
    FilterCommunities {
        /// Which attribute.
        kind: CommunityKind,
        /// Whether the members of the set stay and the rest goes.
        keep: bool,
        /// The set.
        set: String,
    },
    /// `set attribute remove CODE...`: path attributes that are only passed
    /// on, left out.
    RemoveAttributes(Vec<u8>),
    /// `set as-path prepend ASN...`.
    AsPathPrepend(Vec<Asn>),
    /// `set as-path remove-private leading|all [replace]`: only in export
    /// policies.
    RemovePrivate {
        /// Only the ASNs before the first public one.
        leading_only: bool,
        /// Our own AS in place of each.
        replace: bool,
    },
    /// `set next-hop self [all]`.
    NextHopSelf {
        /// With `all`, on the routes a route reflector reflects too, whose
        /// next hop RFC 4456 §10 has it leave alone otherwise.
        all: bool,
    },
    /// `set next-hop blackhole`: the traffic to the route is dropped here
    /// (RFC 7999 §3.3). Only in import policies.
    Blackhole,
    /// `set rpki valid|invalid|not-found`: the validation state the route
    /// is used with from then on in place of the one the lookup gave it
    /// (RFC 6811 §3). Never `disabled`, and only in import policies:
    /// validation rejects a policy that sets it and is some neighbor's
    /// export policy.
    Rpki(RovState),
    /// `set damping off`: the route is used however it flaps. Only in import
    /// policies.
    Undamped,
}

/// How a term ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Accept the route; no further terms run.
    Accept,
    /// Reject the route; no further terms run.
    Reject,
    /// Keep the set actions and continue with the next term.
    Next,
}

/// How a next hop that is link-local alone is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkLocalFormat {
    /// After `::`.
    #[default]
    Native,
    /// By itself.
    Single,
    /// Twice.
    Double,
}

/// What a neighbor in BIRD's language may have that one in bgpfcd's own has no word for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Also {
    /// `disabled`: down until a command starts it.
    Disabled,
    /// `link local next hop format`, if not `native`.
    LinkLocalFormat(LinkLocalFormat),
    /// `direct`: the session goes over one link, and ends with it.
    Direct,
    /// `check link off`: that the link has no carrier is no reason.
    NoLinkCheck,
    /// `rr cluster id`: the cluster that the neighbor is a client in, if not the one that all are
    /// in.
    Cluster(ClusterId),
    /// `free bind`: the session may run from an address that the host does not have yet.
    FreeBind,
    /// `min hold time`: no session with one that wants less, unless it wants none.
    MinHoldTime(u16),
    /// `min keepalive time`: nor with one that wants so little that it would have to be told
    /// more often that we are here.
    MinKeepaliveTime(u16),
    /// `require ...` and `mandatory`: no session with one that does not advertise it.
    Require(Capability),
    /// `allow local as`: how often our AS may be in its paths.
    OwnAs(u8),
    /// `allow bgp_local_pref`: `LOCAL_PREF` goes over the external session, both ways.
    LocalPref,
    /// `allow bgp_med`: received MEDs are sent on to it.
    Med,
    /// `interpret communities off`: the well-known ones are for it alone.
    AnyCommunities,
    /// Without that, of an `rs client`: they are for us too, where RFC 7947 §2.2.4 has a route
    /// server pass them on.
    HeedCommunities,
    /// `path metric off`: the lengths of paths do not count.
    AnyLength,
    /// `igp metric off`: nor how far away the next hops are.
    AnyCost,
    /// `cost`: how far away the next hops are, whatever way there is.
    Cost(u32),
    /// `prefer older`: of two external routes that nothing else tells apart, the one that is used
    /// already stays (RFC 5004).
    PreferOlder,
    /// `med metric on`: MEDs count between any two neighbors.
    AllMeds,
    /// `deterministic med on`. Route selection always is as that says (RFC 4271 §9.1.2.2 c), and
    /// commands of BIRD's tell which routes it set aside.
    DeterministicMed,
    /// `import keep filtered`.
    KeepFiltered,
    /// `enable route refresh off`.
    NoRefresh,
    /// No `enable extended messages`, which bgpfcd's own neighbors always have (RFC 8654 §3).
    NoExtendedMessages,
    /// `long lived graceful restart aware`: the capability is advertised for no family, which
    /// says that we know what stale routes are (RFC 9494 §3.1).
    LongLivedAware,
    /// `disable after cease`: for which subcodes; none is any.
    DisableAfterCease(Vec<u8>),
    /// `error wait time`, `error forget time`, `connect delay time`, `startup hold time`.
    Waits(Waits),
    /// `advertise hostname`: the capability as it goes into the OPEN.
    Advertise(Capability),
    /// `vrf`: the interface of the VRF that it is in.
    Vrf(std::sync::Arc<str>),
}

/// `send-hold-time` (RFC 9687 §4.4, §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendHoldTime {
    /// The RFC 9687 §6 recommendation: max(8 minutes, 2 × Hold Time).
    Default,
    /// 2 × Hold Time, whatever that is, as BIRD has it.
    Twice,
    /// `send-hold-time off`.
    Off,
    /// `send-hold-time N` seconds; validation requires it to exceed the
    /// Hold Time.
    Seconds(u16),
}

/// What `add-path send` sends for a family (RFC 7911 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddPathSend {
    /// `add-path send FAMILY N`: the N best paths of each prefix by the
    /// decision process, among those export policy accepts.
    Best(u32),
    /// `add-path send FAMILY all`: every path export policy accepts.
    All,
}

/// Which routes a `maximum-prefix` statement counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LimitOn {
    /// `maximum-prefix`: those import policy accepted.
    Accepted,
    /// `maximum-prefix-received`: those and the ones it rejected.
    Received,
    /// BIRD's `receive limit`: those that are kept, the rejected ones among them with `import
    /// keep filtered` alone.
    Kept,
    /// `maximum-prefix-out`: those the neighbor is sent.
    Sent,
}

impl LimitOn {
    /// The statement.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            LimitOn::Accepted => "maximum-prefix",
            LimitOn::Received => "maximum-prefix-received",
            LimitOn::Kept => "receive limit",
            LimitOn::Sent => "maximum-prefix-out",
        }
    }
}

/// How long BIRD waits for what, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waits {
    /// After an error, and at most after several in a row.
    pub after_errors: (u32, u32),
    /// Without an error, until the next is the first again.
    pub forget: u32,
    /// Before a connection is tried again.
    pub connect_delay: u32,
    /// For the OPEN of the neighbor.
    pub open: u32,
}

/// `action` of a `maximum-prefix`: what happens once there are more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitAction {
    /// `shutdown`: the session ends with Cease / Maximum Number of Prefixes
    /// Reached (RFC 4271 §6.7 (b), RFC 4486 §4) and restarts as after any
    /// other failure. The default, and what `maximum-prefix-received` does.
    Shutdown,
    /// `restart SECONDS`: the same, but it restarts after that time.
    Restart(Duration),
    /// `discard`: further routes are not kept (RFC 4271 §6.7 (a)); not sent,
    /// for `maximum-prefix-out`, which does nothing else.
    Discard,
    /// `log`: nothing but a line in the log.
    Log,
    /// `disable`: the session ends and stays down until it is started by a command.
    Disable,
}

/// The share of a `maximum-prefix`, in percent, at which it is worth a
/// warning, when the file does not say.
pub const DEFAULT_LIMIT_WARNING: u8 = 80;

/// `maximum-prefix FAMILY N [warn PERCENT] [action ACTION]`, or one of the
/// other two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaximumPrefix {
    /// Which routes it counts.
    pub on: LimitOn,
    /// Of which family.
    pub family: AddressFamily,
    /// How many there may be.
    pub max: u32,
    /// `warn PERCENT`: the share of `max` at which to warn; `None` for `warn
    /// off`.
    pub warn: Option<u8>,
    /// What happens past `max`.
    pub action: LimitAction,
}

/// `graceful-restart yes` and what goes with it (RFC 4724, RFC 8538).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GracefulRestart {
    /// `restart-time`: the Restart Time we advertise (RFC 4724 §3), the
    /// time the neighbor allows our session to come back in after a
    /// restart, and, after our own restart, the time we wait for the
    /// neighbors' End-of-RIB before the routes not learned again are
    /// removed (RFC 4724 §4.1). [`DEFAULT_RESTART_TIME`] when not given.
    pub restart_time: RestartTime,
    /// `stale-time`: the longest the stale routes of a neighbor that
    /// restarted are kept once its session is back, waiting for its
    /// End-of-RIB (RFC 4724 §4.2, RFC 8538 §4.1).
    /// [`DEFAULT_STALE_TIME`] seconds when not given.
    pub stale_time: Duration,
    /// Only the neighbor's routes are kept over a restart, and ours are not said to be:
    /// the capability names no families (RFC 4724 §3). `graceful restart aware` of BIRD's
    /// language.
    pub aware: bool,
}

/// The `restart-time` of a neighbor that sets none, in seconds: 120.
///
/// NOTE(interop): RFC 4724 §4 only suggests "a value less than or equal to
/// the HOLDTIME carried in the OPEN". BIRD (`graceful restart time`) and FRR
/// (`bgp graceful-restart restart-time`) both default to 120 whatever the
/// Hold Time, and bgpfcd does too.
pub const DEFAULT_RESTART_TIME: u16 = 120;

/// The `stale-time` of a neighbor that sets none, in seconds: 360.
///
/// NOTE(interop): RFC 8538 §4.1 requires a stale timer and suggests 180
/// seconds; FRR (`bgp graceful-restart stalepath-time`) defaults to 360, and
/// bgpfcd follows it. BIRD's closest knob, `graceful restart wait`, defaults
/// to 240.
pub const DEFAULT_STALE_TIME: u16 = 360;

/// `enhanced-refresh yes` (the default) and what goes with it (RFC 7313).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnhancedRefresh {
    /// `refresh-stale-time`: the longest the routes of a neighbor that
    /// began a route refresh stay stale while its end is awaited (RFC 7313
    /// §4: "an implementation MAY impose a locally configurable upper
    /// bound on how long it would retain any stale routes").
    /// [`DEFAULT_REFRESH_STALE_TIME`] seconds when not given.
    pub stale_time: Duration,
}

/// The `refresh-stale-time` of a neighbor that sets none, in seconds: 360.
///
/// NOTE(interop): RFC 7313 §4 names no value. FRR bounds the wait for an
/// `EoRR` with its `bgp graceful-restart stalepath-time`, 360 seconds by
/// default, and bgpfcd follows it. BIRD has no setting for it.
pub const DEFAULT_REFRESH_STALE_TIME: u16 = 360;

/// The `limit` of a `dynamic-neighbors` block that sets none.
///
/// NOTE(interop): FRR's `bgp listen limit` is 100 by default too.
pub const DEFAULT_DYNAMIC_LIMIT: u32 = 100;
/// The highest `limit` it takes: each neighbor has a thread.
pub const MAX_DYNAMIC_LIMIT: u32 = 5000;
/// The most neighbors there may be, those of every `dynamic-neighbors` block at
/// its limit included: a route in the RIB names its neighbor with 16 bits.
pub const MAX_NEIGHBORS: usize = 60_000;

/// A `dynamic-neighbors` block: any address in `prefix` that connects to us
/// is a neighbor for as long as it has a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicNeighbors {
    /// The addresses.
    pub prefix: Prefix,
    /// `limit`: how many of them are neighbors at a time.
    pub limit: u32,
    /// What each is, but for its address: `addr` is the network's.
    pub neighbor: Neighbor,
    /// Of a file in BIRD's language, what they are called.
    pub names: Option<crate::bird::Numbered>,
}

impl Neighbor {
    /// What it costs to reach the next hops of its routes, if the file says so.
    #[must_use]
    pub fn fixed_cost(&self) -> Option<u32> {
        self.also.iter().find_map(|a| match a {
            Also::Cost(n) => Some(*n),
            _ => None,
        })
    }

    /// The addresses its block is for: its own, or the range of a
    /// `dynamic-neighbors`.
    #[must_use]
    pub fn scope(&self) -> Prefix {
        self.range.unwrap_or(Prefix::host(self.addr))
    }

    /// Whether it is sent routes of a VPN, `ipv4-vpn` or `ipv6-vpn`.
    #[must_use]
    pub fn is_in_vpn(&self) -> bool {
        (self.families.iter()).any(|f| f.safi.to_u8() == vpn::VPN)
    }

    /// What a message calls the block it comes from.
    pub(crate) fn label(&self) -> String {
        label(self.addr, self.range)
    }
}

impl DynamicNeighbors {
    /// The neighbor at `addr`.
    #[must_use]
    pub fn at(&self, addr: IpAddr) -> Neighbor {
        Neighbor {
            addr,
            ..self.neighbor.clone()
        }
    }
}

/// What a message calls the neighbor block for `addr`, or for `range`.
pub(crate) fn label(addr: IpAddr, range: Option<Prefix>) -> String {
    range.map_or_else(
        || format!("neighbor {addr}"),
        |range| format!("dynamic-neighbors {range}"),
    )
}

/// A `neighbor` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    /// Where it is defined.
    pub pos: Pos,
    /// Its address.
    pub addr: IpAddr,
    /// The prefix of the `dynamic-neighbors` block it comes from; `None`
    /// for a `neighbor`.
    pub range: Option<Prefix>,
    /// `remote-as`.
    pub remote_as: Asn,
    /// `name`: what BIRD's commands know it by ([`Config::protocol_names`]).
    pub name: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `port`: TCP port to connect to (179 by default).
    pub port: u16,
    /// `hold-time` (RFC 4271 §4.2, §10: 90 s by default).
    pub hold_time: HoldTime,
    /// `keepalive-time`; `None` is one third of the Hold Time (RFC 4271 §10).
    pub keepalive_time: Option<Duration>,
    /// `connect-retry-time` (RFC 4271 §10: 120 s by default).
    pub connect_retry_time: Duration,
    /// `send-hold-time`.
    pub send_hold_time: SendHoldTime,
    /// `families`: IPv4 unicast and IPv6 unicast by default.
    pub families: Vec<AddressFamily>,
    /// `import`: the policy applied to routes received.
    pub import: String,
    /// `export`: the policy applied to routes sent.
    pub export: String,
    /// `passive`: never initiate the TCP connection.
    pub passive: bool,
    /// `allow-as-set`: accept `AS_SET` in UPDATEs (RFC 9774 §3 override).
    pub allow_as_set: bool,
    /// `collision-detect-established` (RFC 4271 §6.8, §8.1.1).
    pub collision_detect_established: bool,
    /// `advertisement-interval`: the `MinRouteAdvertisementIntervalTimer`
    /// (RFC 4271 §9.2.1.1), zero for none. `None` takes the RFC 4271 §10
    /// default for the session type once it is known: 30 s external, 5 s
    /// internal.
    pub advertisement_interval: Option<Duration>,
    /// `extended-next-hop`: the families listed in the Extended Next Hop
    /// Encoding capability with an IPv6 next hop (RFC 8950 §4).
    /// `extended-next-hop yes` gives those of the neighbor's that RFC 8950
    /// covers; empty by default.
    pub extended_next_hop: Vec<AddressFamily>,
    /// `restart-limit`: how many automatic restarts in a row after damped
    /// failures before the peer stays Idle until a manual start
    /// (RFC 4486 §4); `None` for `off`, no bound.
    /// [`DEFAULT_RESTART_LIMIT`] when not given.
    pub restart_limit: Option<u32>,
    /// `maximum-prefix`, `maximum-prefix-received` and `maximum-prefix-out`:
    /// upper bounds on the routes from and to the neighbor (RFC 4271 §6.7),
    /// by what they count and family. Empty by default: no limit.
    pub maximum_prefix: Vec<MaximumPrefix>,
    /// `multihop`: the TTL (IPv4) or hop limit (IPv6) of every segment
    /// sent to the neighbor, as written, 255 for the bare keyword. `None`
    /// sends an external neighbor TTL 1, so that it must be directly
    /// connected, and an internal one the system's TTL, as FRR and BIRD
    /// do. Only what is sent: the TTL of what arrives is checked with
    /// `ttl-security`, which excludes `multihop`.
    pub multihop: Option<NonZeroU8>,
    /// `ttl-security [HOPS]`: the Generalized TTL Security Mechanism (RFC
    /// 5082) for a neighbor at most this many hops away, 1 for the bare
    /// keyword. Everything is sent with TTL 255 and only what arrives with
    /// at least 256 less the hops is taken. `None`, the default as RFC 5082
    /// §3 has it, checks nothing.
    pub ttl_security: Option<NonZeroU8>,
    /// `local-address`: the address the session runs from. bgpfcd binds
    /// its own connections to it, and refuses one the neighbor opens to
    /// another of its addresses. `None` lets the kernel choose the source
    /// by route, and accepts a connection on any local address.
    pub local_address: Option<IpAddr>,
    /// `password-file` or `tcp-ao`: how the kernel signs the session's
    /// segments and checks the neighbor's. `None` signs nothing.
    pub authentication: Option<Authentication>,
    /// `bfd`: watch the path to the neighbor with BFD, and end the session
    /// when it fails (RFC 5882 §4.2). `None` does not.
    pub bfd: Option<Bfd>,
    /// `add-path receive FAMILY yes`: the families to accept several paths
    /// per prefix for (RFC 7911 §4, §5), in file order. Empty by default.
    pub add_path_receive: Vec<AddressFamily>,
    /// `add-path send FAMILY N | all`: the families to send several paths
    /// per prefix for, and how many (RFC 7911 §5), in file order. Empty by
    /// default: one path per prefix.
    pub add_path_send: Vec<(AddressFamily, AddPathSend)>,
    /// `graceful-restart yes`, with `restart-time` and `stale-time`: the
    /// Graceful Restart capability is advertised, End-of-RIB follows the
    /// initial update, and the neighbor's routes are kept as stale when its
    /// session ends the way RFC 4724 §4.2 and RFC 8538 §4 describe. `None`,
    /// the default, advertises nothing and keeps RFC 4271's rules.
    pub graceful_restart: Option<GracefulRestart>,
    /// `long-lived-graceful-restart`: the families whose routes may be kept
    /// beyond the Restart Time, each with the Long-Lived Stale Time in seconds
    /// that we advertise, which is also the most we keep the neighbor's for
    /// (RFC 9494 §4.2). By family.
    pub long_lived: Vec<(AddressFamily, u32)>,
    /// What else a file in BIRD's language says of it.
    pub also: Vec<Also>,
    /// `enhanced-refresh`, with `refresh-stale-time`: the Enhanced Route
    /// Refresh capability is advertised, and where the neighbor advertised
    /// it too a route refresh is bracketed by `BoRR` and `EoRR` and the routes
    /// a neighbor does not send again in one are purged (RFC 7313 §3.1,
    /// §4). On by default, as RFC 7313 §4 has a speaker that supports it
    /// advertise it; `None` for `enhanced-refresh no`, which keeps RFC 2918's
    /// rules.
    pub enhanced_refresh: Option<EnhancedRefresh>,
    /// `role` and `role-strict`: our BGP Role on the session (RFC 9234
    /// §4), with strict mode (§4.2) if asked for. `None` by default: no
    /// Role is advertised and the Only to Customer procedures (§5) do not
    /// apply. Validation allows it only on an external session.
    pub role: Option<LocalRole>,
    /// `graceful-shutdown yes`: the session is being drained (RFC 8326
    /// §4.2) until the file says otherwise. Validation allows it only on an
    /// external session. [`GracefulShutdown::Off`] by default.
    pub graceful_shutdown: GracefulShutdown,
    /// `route-reflector-client yes`: the neighbor is a client of ours (RFC
    /// 4456 §6), which makes us a route reflector. Validation allows it
    /// only on an internal session. [`Client::No`] by default.
    pub client: Client,
    /// `local-as`: another AS of ours that the neighbor knows (RFC 7705).
    /// `None` by default: it knows the global one.
    pub local_as: Option<LocalAs>,
    /// `next-hop-self`: the routes that the neighbor is to send the packets for to us,
    /// whoever the next hop is (RFC 4271 §5.1.3). None by default.
    pub next_hop_self: NextHopSelf,
    /// `next-hop-check yes`, the default: an external neighbor a hop away
    /// sends no next hop but itself and what is on a network of ours (RFC
    /// 4271 §6.3 b)).
    pub next_hop_check: NextHopCheck,
    /// `enforce-first-as yes`: the `AS_PATH` of an external neighbor's routes
    /// starts with its AS (RFC 4271 §6.3), unless it is a route server by its
    /// `role`. No by default.
    pub first_as: FirstAs,
    /// `flowspec-validation yes`, the default: the neighbor's flow
    /// specifications are for traffic it would get (RFC 8955 §6).
    pub flow_validation: FlowValidation,
    /// `segment-routing yes-no`: the neighbor is in our segment routing domain.
    /// `None` by default: an internal one is, and one of our confederation.
    pub segment_routing: Option<bool>,
    /// `route-server-client yes-no`: we are a route server and the external
    /// neighbor a client of it (RFC 7947). `No` by default.
    pub route_server_client: RouteServerClient,
    /// `damping`: its routes are damped when they flap (RFC 2439). `None` by
    /// default.
    pub damping: Option<Damping>,
    /// `orf-prefix`: the filters exchanged with the neighbor (RFC 5291).
    pub orf_prefix: OrfPrefix,
    /// `aigp yes-no`: the accumulated IGP metric is exchanged with the
    /// neighbor (RFC 7311 §3.3). `None` takes the default: with an internal
    /// one it is, with an external one not.
    pub aigp: Option<bool>,
    /// `bgpsec`: paths come and go with signatures (RFC 8205). `None` by default.
    pub bgpsec: Option<Bgpsec>,
}

/// `bgpsec yes|required` of a neighbor, with `bgpsec-not-valid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bgpsec {
    /// There is no session without it.
    pub required: bool,
    /// `bgpsec-not-valid`.
    pub not_valid: NotValid,
}

/// What becomes of a route whose signatures are not valid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotValid {
    /// Nothing: policy may ask.
    #[default]
    Accept,
    /// It is not used.
    Drop,
}

/// `local-as ASN [no-prepend] [replace-as]` of a neighbor (RFC 7705).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAs {
    /// The AS.
    pub asn: Asn,
    /// `no-prepend`: the paths of the neighbor's routes are left as they
    /// are ("No Prepend Inbound", §3.3).
    pub no_prepend: bool,
    /// `replace-as`: the neighbor sees this AS and not the global one
    /// ("Replace Old AS", §3.3).
    pub replace: bool,
}

/// `next-hop-self` of a neighbor: for the routes of whom.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NextHopSelf {
    /// Nobody.
    #[default]
    No,
    /// Everybody.
    Yes,
    /// Other ASes.
    External,
    /// Our own AS.
    Internal,
}

/// `next-hop-check yes-no` of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NextHopCheck {
    /// Any next hop that resolves.
    Off,
    /// RFC 4271 §6.3 b) holds, where it applies.
    #[default]
    On,
}

impl From<bool> for NextHopCheck {
    fn from(on: bool) -> NextHopCheck {
        if on {
            NextHopCheck::On
        } else {
            NextHopCheck::Off
        }
    }
}

/// `damping { ... }` of a neighbor (RFC 2439 §4.2), with the parameters of RFC
/// 7196 §6 by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damping {
    /// `suppress N`: the penalty from which on a route is not used.
    pub suppress: u32,
    /// `reuse N`: the penalty below which it is used again.
    pub reuse: u32,
    /// `half-life SECONDS`.
    pub half_life: u32,
    /// `max-suppress SECONDS`: the longest that a route at rest is not used.
    pub max_suppress: u32,
}

impl Damping {
    /// About the highest penalty there can be: `reuse` doubled for each
    /// `half-life` in `max-suppress` (RFC 2439 §4.2), and no more than the
    /// 50,000 of RFC 7196 §6.
    #[must_use]
    pub fn highest(&self) -> u32 {
        let (whole, rest) = (
            self.max_suppress / self.half_life.max(1),
            self.max_suppress % self.half_life.max(1),
        );
        let doubled = u64::from(self.reuse) << whole.min(32);
        // Between two powers of two in a straight line, which is no less.
        let more = doubled.saturating_mul(rest.into()) / u64::from(self.half_life.max(1));
        u32::try_from(doubled.saturating_add(more).min(50_000)).unwrap_or(50_000)
    }
}

impl Default for Damping {
    fn default() -> Damping {
        Damping {
            suppress: 6000,
            reuse: 750,
            half_life: 900,
            max_suppress: 3600,
        }
    }
}

/// `orf-prefix` of a neighbor (RFC 5292).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrfPrefix {
    /// `orf-prefix send NAME`: the neighbor is asked to send only what the
    /// prefix list has.
    pub send: Option<String>,
    /// `orf-prefix receive [N]`: its own list is taken, of up to so many
    /// entries.
    pub receive: Option<u32>,
}

impl OrfPrefix {
    /// The most entries of a neighbor's list by default.
    pub const DEFAULT_ENTRIES: u32 = 1000;
}

/// `route-server-client yes-no` of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteServerClient {
    /// It is not.
    #[default]
    No,
    /// It is sent the routes of the others as they are.
    Yes,
    /// It is, but only the best to each destination, or nothing: `rs client` in BIRD's language
    /// without `secondary`.
    BestOnly,
}

impl From<bool> for RouteServerClient {
    fn from(yes: bool) -> RouteServerClient {
        if yes {
            RouteServerClient::Yes
        } else {
            RouteServerClient::No
        }
    }
}

/// `enforce-first-as yes-no` of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FirstAs {
    /// Any AS will do, as from a route server (RFC 7947 §2.2.2.2). RFC 4271 §6.3: "MAY
    /// check".
    #[default]
    Any,
    /// It is the neighbor's.
    Enforced,
}

impl From<bool> for FirstAs {
    fn from(on: bool) -> FirstAs {
        if on { FirstAs::Enforced } else { FirstAs::Any }
    }
}

/// `flowspec-validation yes-no` of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FlowValidation {
    /// Used as they come.
    Off,
    /// Checked against the unicast routes.
    #[default]
    On,
}

impl From<bool> for FlowValidation {
    fn from(on: bool) -> FlowValidation {
        if on {
            FlowValidation::On
        } else {
            FlowValidation::Off
        }
    }
}

/// `route-reflector-client yes-no` of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Client {
    /// No client of ours: an external neighbor, or a non-client.
    #[default]
    No,
    /// A route reflector client of ours (RFC 4456 §6).
    Yes,
}

impl From<bool> for Client {
    fn from(on: bool) -> Client {
        if on { Client::Yes } else { Client::No }
    }
}

/// `graceful-shutdown yes-no` of a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GracefulShutdown {
    /// The session carries traffic as usual.
    #[default]
    Off,
    /// The routes of the session, sent and received, are marked for others
    /// to move off (RFC 8326 §4.2).
    On,
}

impl From<bool> for GracefulShutdown {
    fn from(on: bool) -> GracefulShutdown {
        if on {
            GracefulShutdown::On
        } else {
            GracefulShutdown::Off
        }
    }
}

/// `bfd yes;` or `bfd { ... }` (RFC 5880).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bfd {
    /// `interval`, in milliseconds: how often packets are sent, and how
    /// often they are taken, while the session is up.
    pub interval: NonZeroU32,
    /// How often they are taken, if that is something else (`min rx interval` of BIRD's language).
    pub receive: Option<NonZeroU32>,
    /// How often they are sent while it is not up, if less often than once in a second (`idle tx
    /// interval` there).
    pub idle: Option<NonZeroU32>,
    /// To wait for the neighbor's first packet (`passive` there).
    pub passive: bool,
    /// `multiplier`: how many packets in a row may go missing before the
    /// neighbor takes the path for down.
    pub multiplier: NonZeroU8,
    /// `multihop`: multihop BFD (RFC 5883) or single-hop (RFC 5881). `None`
    /// goes by what the neighbor is: [`Config::bfd_multihop`].
    pub multihop: Option<bool>,
    /// `password-file`: how the packets are signed.
    pub auth: Option<BfdAuth>,
}

/// The `interval` of a `bfd` that sets none, in milliseconds.
pub const DEFAULT_BFD_INTERVAL: NonZeroU32 = NonZeroU32::new(300).unwrap();
/// The `multiplier` of a `bfd` that sets none.
pub const DEFAULT_BFD_MULTIPLIER: NonZeroU8 = NonZeroU8::new(3).unwrap();

impl Default for Bfd {
    fn default() -> Bfd {
        Bfd {
            interval: DEFAULT_BFD_INTERVAL,
            receive: None,
            idle: None,
            passive: false,
            multiplier: DEFAULT_BFD_MULTIPLIER,
            multihop: None,
            auth: None,
        }
    }
}

/// With what BFD packets are authenticated (RFC 5880 §6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BfdMethod {
    /// The password itself, `simple` in BIRD's language.
    Simple,
    /// An MD5 digest, `keyed md5` there.
    Md5,
    /// A SHA1 digest.
    Sha1,
}

/// A key for BFD that stands in the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfdKey {
    /// The Auth Key ID.
    pub id: u8,
    /// The key.
    pub key: Key,
    /// While it signs, in seconds since 1970.
    pub signs: Range<u64>,
    /// While what it has signed is taken.
    pub accepted: Range<u64>,
}

/// The authentication of BFD packets (RFC 5880 §6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfdAuth {
    /// With what; SHA1 in our own language.
    pub method: BfdMethod,
    /// `password-file`: the file that holds the key.
    pub file: PathBuf,
    /// The keys that stand in the configuration, and in no file.
    pub keys: Vec<BfdKey>,
    /// `password-id`: the Auth Key ID; 1 by default.
    pub key_id: u8,
    /// `meticulous`: Meticulous Keyed SHA1, the default, or Keyed SHA1.
    pub meticulous: bool,
}

/// How the segments of a neighbor's sessions are signed (RFC 4271,
/// "Security Considerations").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// `password-file PATH`: the TCP MD5 signature option (RFC 2385), with
    /// the key the file holds.
    Md5 {
        /// The file.
        file: PathBuf,
    },
    /// The same, with a key that stands in the configuration (`password` of BIRD's
    /// language).
    Md5Key(Key),
    /// `tcp-ao NAME`: the TCP Authentication Option (RFC 5925), with the
    /// keys of a chain.
    Ao {
        /// The name of the [`AoChain`].
        chain: String,
    },
}

/// A key that stands in the configuration, which no message shows.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub Box<[u8]>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({} octets)", self.0.len())
    }
}

/// `tcp-ao NAME { key ... }`: the keys sessions are signed with (RFC 5925),
/// the first of them the one the neighbor is asked to use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AoChain {
    /// Where the block starts.
    pub pos: Pos,
    /// Its name.
    pub name: String,
    /// `key ID { ... }` blocks, in file order; at least one.
    pub keys: Vec<AoKey>,
}

/// `key ID { ... }`: a master key tuple (RFC 5925 §3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AoKey {
    /// `send-id`: the `SendID`; the block's ID by default.
    pub send_id: u8,
    /// `recv-id`: the `RecvID`; the block's ID by default.
    pub recv_id: u8,
    /// `algorithm`.
    pub algorithm: AoAlgorithm,
    /// `include-tcp-options`: the TCP option flag; on by default.
    pub include_options: bool,
    /// `secret-file`: the file that holds the master key.
    pub secret_file: PathBuf,
    /// `secret-format hex`: the file has it in hexadecimal (RFC 5926 §3.1.1).
    pub hex: bool,
    /// The master key, if it stands in the configuration and in no file.
    pub secret: Option<Key>,
}

/// `algorithm` of a TCP-AO key, by the names RFC 5926 §3.1.1.3 has user
/// interfaces give the key derivation functions. HMAC-SHA-1 is the default
/// as it says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AoAlgorithm {
    /// `sha1`: HMAC-SHA-1-96 with `KDF_HMAC_SHA1`.
    #[default]
    HmacSha1,
    /// `aes128`: AES-128-CMAC-96 with `KDF_AES_128_CMAC`.
    Aes128Cmac,
}

/// The `restart-limit` of a neighbor that sets none: the same figure as
/// `bgpfc_fsm::DEFAULT_RESTART_LIMIT`, which this crate does not depend on.
pub const DEFAULT_RESTART_LIMIT: u32 = 10;

impl Neighbor {
    /// Whether the session parameters, the ones a change to which needs
    /// the session reset, are the same. Name, description, policies, the
    /// advertisement interval, the prefix limits and how many paths
    /// `add-path send` sends are not session parameters, nor is
    /// `graceful-shutdown`, which is there to be changed on a running session: the interval
    /// paces what the RIB sends, the limits bound what it keeps and the
    /// paths sent are what it sends, and all change without a reset. The
    /// families `add-path` is on for are: the capability says so in the
    /// OPEN (RFC 7911 §4). So are `multihop`, `ttl-security` and
    /// `local-address`: the local address of a connection cannot change,
    /// and one rule serves them all. `authentication` is left out, since
    /// the secrets are in files this crate does not read: bgpfcd compares
    /// what they hold. So is the list of `orf-prefix send`, which can be sent
    /// again: [`Config::filters`] says what is in it. `bfd` is left out too, as it runs beside the
    /// session. What route reflection makes of the
    /// session is one too, but not the neighbor's alone:
    /// [`Config::reflector`] says it, and
    /// [`ConfigDiff`](crate::ConfigDiff) compares it.
    #[must_use]
    pub fn same_session(&self, other: &Neighbor) -> bool {
        let families = |n: &Neighbor| n.add_path_send.iter().map(|(f, _)| *f).collect::<Vec<_>>();
        if families(self) != families(other) {
            return false;
        }
        // What is not named here is a session parameter, so that a new
        // statement resets the session until it is known not to have to.
        let other = other.clone();
        let same = Neighbor {
            pos: other.pos,
            range: other.range,
            name: other.name.clone(),
            description: other.description.clone(),
            import: other.import.clone(),
            export: other.export.clone(),
            advertisement_interval: other.advertisement_interval,
            maximum_prefix: other.maximum_prefix.clone(),
            add_path_send: other.add_path_send.clone(),
            graceful_shutdown: other.graceful_shutdown,
            client: other.client,
            bfd: other.bfd.clone(),
            authentication: other.authentication.clone(),
            orf_prefix: OrfPrefix {
                send: other.orf_prefix.send.clone(),
                receive: self.orf_prefix.receive,
            },
            ..self.clone()
        };
        same == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No `rpki` block is `mode disabled` with every default (issues #60,
    /// #72): the file never asked for validation.
    #[test]
    fn neighbors_without_a_name_are_numbered() {
        let one = |addr: &str, more: &str| {
            format!("neighbor {addr} {{ {more} remote-as 65001; import ANY; export ANY; }}\n")
        };
        let text = [
            "router-id 192.0.2.1; local-as 65000; policy ANY { term t { action accept; } }\n",
            &one("192.0.2.9", ""),
            &one("192.0.2.3", "name bgp2;"),
            &one("192.0.2.5", ""),
        ]
        .concat();
        let config = crate::parse_str("t", &text).unwrap();
        let names = config.protocol_names();
        let names: Vec<_> = (names.iter())
            .map(|(a, n)| (a.to_string(), n.as_str()))
            .collect();
        let is = |a: &str, n| (a.to_owned(), n);
        assert_eq!(
            names,
            [
                is("192.0.2.9", "bgp1"),
                is("192.0.2.3", "bgp2"),
                is("192.0.2.5", "bgp3")
            ]
        );
    }

    #[test]
    fn the_implicit_rpki_block_is_disabled() {
        let implicit = Rpki::implicit();
        assert_eq!(implicit, Rpki::defaults(RpkiMode::Disabled));
        assert_eq!(Rpki::default(), implicit);
        assert_eq!(implicit.mode, RpkiMode::Disabled);
        assert_eq!(implicit.enforcement, Rpki::DEFAULT_ENFORCEMENT);
        assert_eq!(implicit.startup, Startup::Accept);
        assert_eq!(implicit.caches, []);
        assert_eq!(implicit.sidecar, RpkiSidecar::default());
        assert_eq!(implicit.sidecar.pos, None);
        assert_eq!(
            (implicit.backoff_min, implicit.backoff_max),
            (Rpki::DEFAULT_BACKOFF_MIN, Rpki::DEFAULT_BACKOFF_MAX)
        );
    }

    /// What acts on the routes' states is not the RTR client's business:
    /// a block that differs only there asks the client for the same. Nor
    /// is the keep-alive, which bgpfcd sets on the client's connections.
    #[test]
    fn the_client_is_the_same_whatever_acts_on_the_state() {
        let a = Rpki::defaults(RpkiMode::External);
        let b = Rpki {
            enforcement: Enforcement::Off,
            startup: Startup::Hold,
            aspa: AspaMode::Monitor,
            tcp_keepalive: RpkiKeepalive {
                count: 3,
                ..RpkiKeepalive::DEFAULT
            },
            ..a.clone()
        };
        assert!(a.same_as(&b));
        assert_ne!(a, b);
        assert!(!a.same_as(&Rpki {
            version: 0,
            ..b.clone()
        }));
    }

    /// The keep-alive's defaults notice a dead cache within two minutes,
    /// and its bounds are the kernel's (`include/net/tcp.h`).
    #[test]
    fn the_keepalive_defaults_and_bounds() {
        let k = Rpki::implicit().tcp_keepalive;
        assert_eq!(k, RpkiKeepalive::DEFAULT);
        assert_eq!(k, RpkiKeepalive::default());
        assert_eq!(
            (k.idle, k.interval, k.count),
            (Duration::from_secs(60), Duration::from_secs(10), 6)
        );
        assert_eq!(k.detection_time(), Duration::from_secs(120));
        assert_eq!(k.to_string(), "idle 60 interval 10 count 6");
        // MAX_TCP_KEEPIDLE, MAX_TCP_KEEPINTVL, MAX_TCP_KEEPCNT.
        assert_eq!(RpkiKeepalive::MAX_IDLE.as_secs(), 32_767);
        assert_eq!(RpkiKeepalive::MAX_INTERVAL.as_secs(), 32_767);
        assert_eq!(RpkiKeepalive::MAX_COUNT, 127);
        let longest = RpkiKeepalive {
            idle: RpkiKeepalive::MAX_IDLE,
            interval: RpkiKeepalive::MAX_INTERVAL,
            count: RpkiKeepalive::MAX_COUNT,
        };
        assert_eq!(longest.detection_time(), Duration::from_secs(32_767 * 128));
    }

    /// The back-off follows the mode; nothing else does.
    #[test]
    fn the_defaults_differ_by_mode_in_the_backoff_only() {
        assert_eq!(
            Rpki::default_backoff(RpkiMode::External),
            (Duration::from_secs(1), Duration::from_secs(600))
        );
        assert_eq!(
            Rpki::default_backoff(RpkiMode::Sidecar),
            (Duration::from_secs(1), Duration::from_secs(30))
        );
        let sidecar = Rpki::defaults(RpkiMode::Sidecar);
        assert_eq!(sidecar.backoff_max, Rpki::SIDECAR_BACKOFF_MAX);
        let external = Rpki::defaults(RpkiMode::External);
        assert_eq!(
            Rpki {
                mode: RpkiMode::External,
                backoff_max: Rpki::DEFAULT_BACKOFF_MAX,
                ..sidecar
            },
            external
        );
    }

    /// Where the block is does not matter; any setting does.
    #[test]
    fn a_sidecar_is_the_same_wherever_it_is_written() {
        let a = RpkiSidecar::default();
        let moved = RpkiSidecar {
            pos: Some(Pos { line: 9, col: 5 }),
            ..a.clone()
        };
        assert!(a.same_as(&moved));
        assert_ne!(a, moved);
        let changed = [
            RpkiSidecar {
                binary: PathBuf::from("/opt/routinator/bin/routinator"),
                ..a.clone()
            },
            RpkiSidecar {
                rtr_listen: "127.0.0.1:3323".parse().unwrap(),
                ..a.clone()
            },
            RpkiSidecar {
                tals: vec!["ripe-pilot".to_owned()],
                ..a.clone()
            },
            RpkiSidecar {
                server_args: vec!["--rtr-tcp-keepalive=30".to_owned()],
                ..a.clone()
            },
            RpkiSidecar {
                failure_threshold: 6,
                ..a.clone()
            },
        ];
        for other in changed {
            assert!(!a.same_as(&other), "{other:?}");
        }
    }
}
