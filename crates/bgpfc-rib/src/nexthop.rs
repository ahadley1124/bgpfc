//! Next hops resolved against the kernel's routing table (RFC 4271 §9.1.2,
//! §9.1.2.1).
//!
//! The RIB keeps a copy of the routes of the kernel's main table a next
//! hop may resolve through ([`KernelUpdate`]: what `bgpfc_fib::kernel`
//! keeps, which is never bgpfcd's own routes nor a default route), and
//! resolves every next hop its routes use against it by longest match,
//! the lowest metric among routes to the same prefix: "only the longest
//! matching route SHOULD be considered" (RFC 4271 §9.1.2.1 1)), and the
//! route the kernel itself would use. A route whose next hop does not
//! resolve stays in the Adj-RIB-In but is no candidate (RFC 4271 §9.1.2:
//! it "MUST be excluded from the Phase 2 decision function";
//! [`Held::NextHop`]), and becomes one again, with
//! no UPDATE, when it resolves.
//!
//! A resolved next hop gives the hop the FIB installs a route through:
//! the immediate gateway and interface of the kernel route that resolves
//! it, or the next hop itself on the interface of a connected route
//! ([`Hop`]), as BIRD's `gateway recursive` and FRR do.
//!
//! The next hops in use are few (one per eBGP peer, tens with iBGP), and
//! each knows the destinations that have a route through it: a change of
//! the kernel's table decides again only the destinations of the next
//! hops whose resolution it changed, however large the table.
//!
//! Without a kernel table, the library's default as validation's
//! `NullSource` is, every next hop resolves to itself with no interface:
//! every route is a candidate, as before resolution existed.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Instant;

use bgpfc_rpki::PrefixSet;
use bgpfc_wire::encap::{Encap, Stack};
use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::scope;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::Label;

use crate::Held;
use crate::attr_set::AttrSet;
use crate::attrs::Forward;
use crate::decision::Neighbor;
use crate::fec::{Fecs, LabelPolicy};
use crate::labels::Labels;
use crate::local::Way;
use crate::memory::{Use, block, room};
use crate::multipath::{Weighted, came_with};
use crate::peer::PeerInfo;
use crate::pool::{AttrPool, Packed};
use crate::sorted::{Listed, Sorted};
use crate::store::{Dest, DestMut, Route};

/// A route of the kernel's main table a next hop may resolve through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelRoute {
    /// Its destination.
    pub prefix: Prefix,
    /// Its metric (`RTA_PRIORITY`): of several routes to one prefix, the
    /// kernel uses the lowest.
    pub metric: u32,
    /// Where it sends what it matches.
    pub via: Via,
    /// Who installed it (`rtm_protocol`).
    pub protocol: u8,
    /// Whether it shares what it matches among several next hops, of which `via` is the first.
    pub is_shared: bool,
}

/// Where a kernel route sends what it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Through `gateway`, or straight to the destination on the link for
    /// a connected or device route, out of interface `oif`.
    Unicast {
        /// The gateway, if any.
        gateway: Option<IpAddr>,
        /// The interface index.
        oif: u32,
        /// Whether the gateway is on the link of `oif` though no route
        /// covers it (`RTNH_F_ONLINK`): a route through it needs it too.
        onlink: bool,
        /// The labels it puts on what it sends (`RTA_ENCAP`), as that of an IGP with
        /// segment routing or of LDP does.
        labels: Stack,
    },
    /// Nowhere: a blackhole, unreachable, prohibit or throw route, or one
    /// with no usable next hop. Nothing resolves through it, and a more
    /// specific one shadows a covering route, as in the kernel.
    Unreachable,
}

/// What a route goes to: its next hop, and what the next hop wants packets put into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    /// The next hop.
    pub addr: IpAddr,
    /// What the route's label or SID has packets put into; [`Encap::None`] for a route without
    /// one.
    pub encap: Encap,
    /// The label of our own that the route has ([`crate::fec`]).
    pub label: Option<Label>,
}

impl From<IpAddr> for Target {
    fn from(addr: IpAddr) -> Target {
        Target {
            addr,
            encap: Encap::None,
            label: None,
        }
    }
}

impl fmt::Display for Target {
    /// The next hop, then what packets are put into, if anything.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.addr.fmt(f)?;
        if !self.encap.is_nothing() {
            write!(f, " {}", self.encap)?;
        }
        Ok(())
    }
}

impl Target {
    /// The address to find a route to. RFC 9252 §5: "The ingress PE SHOULD perform resolvability
    /// check for the `SRv6` Service SID before considering the route"; the packets go there, and
    /// not to the next hop.
    fn reached_at(&self) -> IpAddr {
        match self.encap {
            Encap::Srv6(sid) => sid.into(),
            // An IPv6 one that stands for an IPv4 one (RFC 4659 §3.2.1.1, RFC 4798 §2).
            Encap::Mpls(_) => self.addr.to_canonical(),
            Encap::None => self.addr,
        }
    }
}

/// Which copy of the kernel's routes an update is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelTable {
    /// That of the routes of the RIB themselves: the main one, or that of the VRF.
    Own,
    /// The main one, for the RIB of a VRF: there the next hops are found of routes with a label
    /// or a SID, which come from the network between the routers of a VPN.
    Core,
}

/// Where route selection has the interior cost to a next hop from (RFC 4271
/// §9.1.2.2 e)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IgpCost {
    /// Nowhere: "If the `NEXT_HOP` hop for a route is reachable, but no cost
    /// can be determined, then this step should be skipped (equivalently,
    /// consider all routes to have equal costs)."
    #[default]
    Off,
    /// The metric of the kernel route that resolves it. That is what the
    /// daemon that installed the route wrote there, which only some have
    /// be the cost of the path (`docs/config.md`, "Working with an IGP").
    KernelMetric,
    /// What the protocol says that found our own route to it ([`crate::Rib::learn`]): as BIRD
    /// does, nothing on a network of ours, and [`UNKNOWN_COST`] where nobody says.
    Learned,
}

/// What it costs to reach a next hop through a route that has no cost.
///
/// NOTE(interop): BIRD has any next hop whose cost it knows before such a one.
pub const UNKNOWN_COST: u32 = 0x8000_0000;

/// What it costs to reach a next hop that there is no way to, for a route that counts all the
/// same ([`Forward::Loose`]): more than any other.
pub const UNREACHED: u32 = u32::MAX;

/// What the kernel's table is, or what changed in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelUpdate {
    /// The whole table, replacing the copy: at startup, and after
    /// notifications were lost or an interface or address went away.
    Table {
        /// The routes.
        routes: Vec<KernelRoute>,
        /// The interfaces, index and name, for display.
        links: Vec<(u32, String)>,
        /// The addresses of this host.
        addresses: Vec<IpAddr>,
        /// The link-local address of each interface, by index, that has one.
        link_locals: Vec<(u32, Ipv6Addr)>,
        /// The networks that the interfaces have addresses in.
        networks: Vec<OnLink>,
        /// The interfaces, by index, that packets cannot go out of.
        faults: Vec<(u32, Fault)>,
    },
    /// Changes, in the order the kernel made them.
    Changes(Vec<KernelChange>),
}

/// One change of the kernel's table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelChange {
    /// A route added, or replacing the one with its prefix and metric.
    Route(KernelRoute),
    /// The route with this prefix and metric removed.
    Gone {
        /// Its destination.
        prefix: Prefix,
        /// Its metric.
        metric: u32,
    },
    /// An interface's name, for display.
    Link {
        /// The index.
        index: u32,
        /// The name.
        name: String,
    },
    /// An interface gone.
    LinkGone(u32),
    /// An address this host has now.
    Address(IpAddr),
    /// One it no longer has on any interface.
    AddressGone(IpAddr),
    /// The link-local address of an interface, or that it has none now.
    LinkLocal(u32, Option<Ipv6Addr>),
    /// All the networks that the interfaces have addresses in now.
    Networks(Vec<OnLink>),
    /// All the interfaces that packets cannot go out of now.
    Faults(Vec<(u32, Fault)>),
    /// Of the routers of our static routes that are watched ([`Way::Alive`]),
    /// those that answer now. Not the kernel's to say, but it comes to the same.
    Alive(Vec<IpAddr>),
}

/// Why packets cannot go out of an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fault {
    /// It is down.
    Down,
    /// It is up, and has no carrier.
    NoCarrier,
}

/// A network that an interface has an address in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OnLink {
    /// The network: of a link between two, or of an address that is one by itself, 32 or 128
    /// bits.
    pub prefix: Prefix,
    /// The interface.
    pub index: u32,
    /// The address.
    pub addr: IpAddr,
}

/// What a FIB route goes through: the immediate next hop and the
/// interface it is reached on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hop {
    /// The gateway: the next hop itself when it is on a connected
    /// network, else the gateway of the kernel route that resolves it.
    pub gateway: IpAddr,
    /// The interface index; `None` without a kernel table.
    pub oif: Option<u32>,
    /// Whether the gateway is on the interface's link though no route
    /// covers it, as the kernel route that resolves the next hop says
    /// (`onlink`, such as an IGP's route over an unnumbered link): the
    /// kernel takes a route through it only so marked.
    pub onlink: bool,
    /// What packets are put into: what the route says ([`Target::encap`]) within the labels
    /// of the kernel route that resolves the next hop.
    pub encap: Encap,
    /// The address that packets of our own go out with, if policy says one.
    pub source: Option<IpAddr>,
    /// The metric of the route (`RTA_PRIORITY`), if policy says one: the same for all of
    /// its hops.
    pub metric: Option<u32>,
}

/// What stands for the next hop of a route that the kernel has a route for
/// already, and we install none ([`Resolution::Kernel`]).
pub const KERNELS: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

impl Hop {
    /// Nowhere: what goes to the destination is dropped (RFC 7999 §3.3). The
    /// unspecified address is no host's, so it is the gateway of no other
    /// hop (RFC 1122 §3.2.1.3).
    pub const DISCARD: Hop = Hop {
        gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        oif: None,
        onlink: false,
        encap: Encap::None,
        source: None,
        metric: None,
    };

    /// The same, and who sent a packet is told that the destination is unreachable (`RTN_UNREACHABLE`).
    /// No host has an address in 0.0.0.0/8 either.
    pub const UNREACHABLE: Hop = Hop {
        gateway: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 7)),
        ..Hop::DISCARD
    };

    /// The same, and who sent it is told that it is not allowed (`RTN_PROHIBIT`).
    pub const PROHIBIT: Hop = Hop {
        gateway: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 8)),
        ..Hop::DISCARD
    };

    /// All of those that go nowhere.
    pub const DROPS: [Hop; 3] = [Hop::DISCARD, Hop::UNREACHABLE, Hop::PROHIBIT];

    const fn to(gateway: IpAddr, interface: u32) -> Hop {
        Hop {
            gateway,
            oif: Some(interface),
            onlink: false,
            encap: Encap::None,
            source: None,
            metric: None,
        }
    }

    /// Whether it is to the link itself, whose neighbors the kernel finds.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_link(&self) -> bool {
        scope::raw(self.gateway) == IpAddr::V6(LINK)
    }

    /// What a hop through `gateway` does with packets, if it is one of [`Hop::DROPS`].
    ///
    /// Time: O(1).
    #[must_use]
    pub fn drops(gateway: IpAddr) -> Option<&'static str> {
        let at = Hop::DROPS.iter().position(|h| h.gateway == gateway)?;
        Some(["blackhole", "unreachable", "prohibit"][at])
    }

    /// Whether it goes nowhere.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_discard(&self) -> bool {
        Hop::DROPS.iter().any(|h| h.gateway == self.gateway)
    }
}

/// What a next hop resolves to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// No kernel route covers it, or the one that does forwards nothing:
    /// the routes that use it are no candidates (RFC 4271 §9.1.2).
    Unresolved,
    /// It is an address of this host: RFC 4271 §6.3 a), "It MUST NOT be
    /// the IP address of the receiving speaker", and §5.1.3, "A BGP speaker
    /// SHALL NOT install a route with itself as the next hop."
    Ours,
    /// There is none to resolve: a route of our own ([`crate::local`]).
    Kernel,
    /// Reachable through `hop`.
    Resolved {
        /// What the FIB installs its routes through.
        hop: Hop,
        /// The kernel route that resolves it; `None` without a kernel
        /// table.
        through: Option<Prefix>,
        /// The interior cost of reaching it ([`IgpCost`]): 0 on a connected
        /// network, and wherever none is known.
        cost: u32,
    },
}

impl Resolution {
    /// What the next hop costs a route that counts whether there is a way there or not.
    ///
    /// Time: O(1).
    pub(crate) const fn loose_cost(&self) -> u32 {
        match self {
            Resolution::Unresolved | Resolution::Ours => UNREACHED,
            Resolution::Kernel | Resolution::Resolved { .. } => self.cost(),
        }
    }

    /// The hop, if resolved.
    ///
    /// Time: O(1).
    #[must_use]
    pub const fn hop(&self) -> Option<Hop> {
        match self {
            Resolution::Resolved { hop, .. } => Some(*hop),
            Resolution::Unresolved | Resolution::Ours | Resolution::Kernel => None,
        }
    }

    /// The interior cost, 0 if it does not resolve.
    ///
    /// Time: O(1).
    #[must_use]
    pub const fn cost(&self) -> u32 {
        match self {
            Resolution::Resolved { cost, .. } => *cost,
            Resolution::Unresolved | Resolution::Ours | Resolution::Kernel => 0,
        }
    }

    /// How specific the route is that resolves it.
    fn through_len(&self) -> Option<u8> {
        match self {
            Resolution::Resolved { through, .. } => through.map(|p| p.prefix_len()),
            _ => None,
        }
    }

    /// Whether the next hop resolves.
    ///
    /// Time: O(1).
    #[must_use]
    pub const fn is_resolved(&self) -> bool {
        matches!(self, Resolution::Resolved { .. })
    }
}

/// One next hop the RIB's routes use, for the control plane and logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextHopReport {
    /// The next hop, as the routes have it after import policy, and what it wants packets put
    /// into.
    pub to: Target,
    /// What it resolves to.
    pub resolution: Resolution,
    /// The name of the interface of its hop, when known.
    pub interface: Option<String>,
    /// Routes in the Adj-RIBs-In with it, held ones included.
    pub routes: usize,
    /// Our label for what is sent there, if we give any.
    pub label: Option<Label>,
}

impl fmt::Display for NextHopReport {
    /// `blackhole`, `ADDR unresolved`, `ADDR is our own address`, or `ADDR via GATEWAY dev NAME` (`dev` with the
    /// index when the name is unknown, nothing without an interface), then
    /// ` onlink` when the gateway is, all that packets are put into when labels of the way there
    /// are part of it, and ` cost N` when somebody says one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = Hop::drops(self.to.addr) {
            return f.write_str(name);
        }
        match self.resolution {
            Resolution::Unresolved => write!(f, "{} unresolved", self.to),
            Resolution::Ours => write!(f, "{} is our own address", self.to),
            Resolution::Kernel => f.write_str("none"),
            Resolution::Resolved { hop, cost, .. } => {
                write!(f, "{} via {}", self.to, hop.gateway)?;
                match (&self.interface, hop.oif) {
                    (Some(name), _) => write!(f, " dev {name}")?,
                    (None, Some(oif)) => write!(f, " dev {oif}")?,
                    (None, None) => {}
                }
                if hop.onlink {
                    f.write_str(" onlink")?;
                }
                if hop.encap != self.to.encap && !hop.encap.is_nothing() {
                    write!(f, " {}", hop.encap)?;
                }
                if cost > 0 && cost != UNKNOWN_COST {
                    write!(f, " cost {cost}")?;
                }
                Ok(())
            }
        }
    }
}

/// What a change of the kernel's table did (see
/// [`Rib::kernel`](crate::Rib::kernel)), for the caller to log: counts,
/// as for a [`Rejudged`](crate::Rejudged), and the next hops it moved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NextHopsChanged {
    /// Next hops that resolve now and did not.
    pub resolved: usize,
    /// Next hops that no longer resolve.
    pub unresolved: usize,
    /// Next hops that resolve through another gateway or interface.
    pub moved: usize,
    /// Next hops reached as before at another cost ([`IgpCost`]).
    pub recosted: usize,
    /// Each of those next hops, as it is now, in address order: as many
    /// as next hops in use at most, never one per route.
    pub next_hops: Vec<NextHopReport>,
    /// What became of each of them.
    pub shifts: Vec<Shift>,
    /// Routes the change took out of use: candidates before, held after.
    pub held: usize,
    /// Routes it put back into use: held before, candidates after.
    pub released: usize,
    /// Destinations where the decision process then chose another route,
    /// or none. A route whose next hop moved stays the best: it changes
    /// in the FIB only.
    pub best_changed: usize,
}

/// How a next hop's resolution changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    /// It resolves and did not.
    Resolved,
    /// It no longer resolves.
    Unresolved,
    /// It resolves through another hop, or is on a network of ours now, or no longer.
    Moved,
    /// It resolves through the same hop at another cost.
    Recosted,
    /// It resolves through the same hop as before, by a route that is more specific or less:
    /// only for routes that cover the next hop does that matter.
    Rerouted,
}

/// The kernel routes of one family, by prefix, each prefix's routes in
/// metric order.
#[derive(Debug)]
struct Family {
    routes: BTreeMap<Prefix, Vec<KernelRoute>>,
    /// Routes per prefix length, so that a lookup tries only the lengths
    /// there are: a main table has a handful.
    lengths: [u32; 129],
}

impl Default for Family {
    fn default() -> Family {
        Family {
            routes: BTreeMap::new(),
            lengths: [0; 129],
        }
    }
}

impl Family {
    fn insert(&mut self, route: KernelRoute) {
        let routes = self.routes.entry(route.prefix).or_default();
        match routes.binary_search_by_key(&route.metric, |r| r.metric) {
            Ok(i) => routes[i] = route,
            Err(i) => {
                // By one: nearly every prefix has one route, and a first insert would
                // make room for four. Each insert then copies the list, which is
                // short: the few routes the kernel has to one prefix.
                routes.reserve_exact(1);
                routes.insert(i, route);
                self.lengths[usize::from(route.prefix.prefix_len())] += 1;
            }
        }
    }

    fn remove(&mut self, prefix: Prefix, metric: u32) {
        let Some(routes) = self.routes.get_mut(&prefix) else {
            return;
        };
        if let Ok(i) = routes.binary_search_by_key(&metric, |r| r.metric) {
            routes.remove(i);
            self.lengths[usize::from(prefix.prefix_len())] -= 1;
            if routes.is_empty() {
                self.routes.remove(&prefix);
            } else {
                routes.shrink_to_fit();
            }
        }
    }

    /// The longest prefix of `max` bits at most that covers `addr`, with its lowest-metric
    /// route; not that of a default route, which covers all there is.
    fn lookup(&self, addr: IpAddr, max: u8) -> Option<(Prefix, u32, Via)> {
        (1..=max)
            .rev()
            .filter(|&len| self.lengths[usize::from(len)] > 0)
            .find_map(|len| {
                let p = Prefix::new(addr, len)?;
                let route = self.routes.get(&p)?.first()?;
                Some((p, route.metric, route.via))
            })
    }

    fn len(&self) -> usize {
        self.routes.values().map(Vec::len).sum()
    }
}

/// Routes of our own that go somewhere, as the kernel's do, each with its cost.
#[derive(Debug)]
struct Ways {
    routes: BTreeMap<Prefix, (Via, u32)>,
    /// How many there are of each prefix length.
    lengths: [u32; 129],
}

impl Default for Ways {
    fn default() -> Ways {
        Ways {
            routes: BTreeMap::new(),
            lengths: [0; 129],
        }
    }
}

impl Ways {
    fn of(all: impl Iterator<Item = (Prefix, (Via, u32))>) -> Ways {
        let mut ways = Ways::default();
        for (prefix, way) in all {
            ways.set(prefix, Some(way));
        }
        ways
    }

    /// Have the route to `prefix` be `way`; whether that is another than before.
    ///
    /// Time: O(log n), n of them.
    fn set(&mut self, prefix: Prefix, way: Option<(Via, u32)>) -> bool {
        let old = match way {
            Some(way) => self.routes.insert(prefix, way),
            None => self.routes.remove(&prefix),
        };
        let count = &mut self.lengths[usize::from(prefix.prefix_len())];
        match (old.is_some(), way.is_some()) {
            (false, true) => *count += 1,
            (true, false) => *count -= 1,
            _ => {}
        }
        old != way
    }

    /// The prefixes that go another way in `new`, or are in one of the two alone.
    ///
    /// Time: O(n log n), n of them.
    fn others(&self, new: &Ways) -> Vec<Prefix> {
        let both = self.routes.keys().chain(new.routes.keys());
        let moved = both.filter(|p| self.routes.get(p) != new.routes.get(p));
        moved.copied().collect()
    }

    /// The longest prefix that covers `addr`.
    ///
    /// Time: O(w log n), n of them, w the prefix lengths in use.
    fn lookup(&self, addr: IpAddr) -> Option<(Prefix, (Via, u32))> {
        if self.routes.is_empty() {
            return None;
        }
        (0..=Prefix::host(addr).prefix_len())
            .rev()
            .filter(|&len| self.lengths[usize::from(len)] > 0)
            .find_map(|len| {
                let p = Prefix::new(addr, len)?;
                Some((p, *self.routes.get(&p)?))
            })
    }
}

/// Whether the route to `prefix`, once installed, would be the longest match of its own next
/// hop `to`, which resolves as `found` without it.
///
/// RFC 4271 §9.1.2: "if it would become unresolvable if the route was installed in the routing
/// table, the BGP route MUST be excluded from the Phase 2 decision function"; §9.1.2.1:
/// "Mutually recursive routes (routes resolving each other or themselves) also fail the
/// resolvability check."
///
/// Time: O(1).
pub(crate) fn would_hide(prefix: Prefix, to: Target, found: &Resolution) -> bool {
    let Resolution::Resolved {
        through: Some(through),
        ..
    } = found
    else {
        return false;
    };
    // What is put into a tunnel is looked up elsewhere.
    prefix.prefix_len() > through.prefix_len()
        && to.encap == Encap::None
        && prefix.covers(to.addr.to_canonical())
}

/// Whether `addr` is the first or the last of `prefix`, an IPv4 network of more than two.
fn stands_for_all(prefix: Prefix, addr: IpAddr) -> bool {
    let (IpAddr::V4(first), IpAddr::V4(addr)) = (prefix.addr(), addr) else {
        return false;
    };
    let len = u32::from(prefix.prefix_len());
    let hosts = u32::MAX.checked_shr(len).unwrap_or(0);
    len < 31 && [first.to_bits(), first.to_bits() | hosts].contains(&addr.to_bits())
}

/// Where a route of another protocol leads, without a hop nowhere, and at what cost.
pub(crate) type LearnedWay = (Option<Hop>, u32);

/// What stands for a link as a gateway: no host has it (RFC 4291 §2.6.1).
pub(crate) const LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);

/// What covers every link-local next hop: those that a change of the
/// interfaces may move.
fn link_locals() -> Prefix {
    // invariant: the length is one of IPv6's.
    Prefix::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10).unwrap()
}

/// The copy of the kernel's routes a next hop may resolve through.
#[derive(Debug, Default)]
pub(crate) struct Kernel {
    v4: Family,
    v6: Family,
    /// The static routes of our own that go somewhere, which a next hop may resolve through
    /// as well: BIRD has them in the one table with the others.
    own: Ways,
    /// The routers that those go to, on networks of ours.
    gateways: HashSet<IpAddr>,
    /// Those of them whose interface the route says, each alone.
    placed: Ways,
    /// Those that another protocol has found, likewise.
    learned: Ways,
    /// The routers that those go to and that no network of ours has, each alone.
    routers: Ways,
    /// The addresses of this host, in canonical form.
    ours: HashSet<IpAddr>,
    /// The link-local address of each interface.
    link_locals: HashMap<u32, Ipv6Addr>,
    /// The networks that the interfaces have addresses in, in their order.
    networks: Vec<OnLink>,
    /// The lengths of their prefixes.
    network_lengths: BTreeSet<u8>,
    /// The interfaces that packets cannot go out of.
    faults: HashMap<u32, Fault>,
    /// The routers of static routes that answer.
    alive: HashSet<IpAddr>,
    /// Of `networks`, those that are as if they were not there while their interface has no
    /// carrier, and which has none.
    unlit: HashSet<(Prefix, u32)>,
    /// Which interface has each of those addresses.
    interfaces: HashMap<IpAddr, u32>,
    /// The first address of each interface that others than those on its link can use, of IPv6
    /// if `true`.
    chosen: HashMap<(u32, bool), IpAddr>,
    /// Where the costs come from.
    igp_cost: IgpCost,
    /// Whether a next hop may resolve through a default route.
    through_default: bool,
}

impl Kernel {
    fn family(&mut self, prefix: Prefix) -> &mut Family {
        match prefix {
            Prefix::V4 { .. } => &mut self.v4,
            // The kernel has routes to IP prefixes alone.
            Prefix::V6 { .. } | Prefix::Object(_) => &mut self.v6,
        }
    }

    /// Forget what the kernel said, and keep what others did.
    fn not_of_the_kernel(&mut self) {
        *self = Kernel {
            igp_cost: self.igp_cost,
            through_default: self.through_default,
            learned: std::mem::take(&mut self.learned),
            routers: std::mem::take(&mut self.routers),
            alive: std::mem::take(&mut self.alive),
            unlit: std::mem::take(&mut self.unlit),
            ..Kernel::default()
        };
    }

    /// Add `route`, or replace the one with its prefix and metric.
    ///
    /// Time: O(log n).
    pub(crate) fn insert(&mut self, route: KernelRoute) {
        self.family(route.prefix).insert(route);
    }

    /// Have the interfaces be on `networks` from now on; those that are new or gone.
    ///
    /// Time: O(n log n), n of them.
    fn set_networks(&mut self, mut networks: Vec<OnLink>) -> Vec<Prefix> {
        networks.sort_unstable();
        self.network_lengths = networks.iter().map(|n| n.prefix.prefix_len()).collect();
        (self.interfaces, self.chosen) = Default::default();
        for n in &networks {
            self.interfaces.entry(n.addr).or_insert(n.index);
            let is_far = !matches!(n.addr, IpAddr::V6(a) if a.is_unicast_link_local());
            if is_far {
                let of = (n.index, n.addr.is_ipv6());
                self.chosen.entry(of).or_insert(n.addr);
            }
        }
        let old = std::mem::replace(&mut self.networks, networks);
        let has = |all: &[OnLink], n: &&OnLink| all.binary_search(n).is_ok();
        let gone = old.iter().filter(|n| !has(&self.networks, n));
        let new = self.networks.iter().filter(|n| !has(&old, n));
        gone.chain(new).map(|n| n.prefix).collect()
    }

    /// Whether `addr` is that of a host on a network that an interface has an address in: not
    /// the first or the last of an IPv4 one, which stand for the network and for all of its
    /// hosts (RFC 1122 §3.2.1.3), but where it is of two addresses (RFC 3021).
    ///
    /// Time: O(w log n), n the networks, w their lengths.
    fn is_near(&self, addr: IpAddr) -> bool {
        let of = |len: &u8| Prefix::new(addr, *len);
        let covering = self.network_lengths.iter().filter_map(of).flat_map(|p| {
            let from = self.networks.partition_point(|n| n.prefix < p);
            self.networks[from..]
                .iter()
                .take_while(move |n| n.prefix == p)
        });
        let is_host = |n: &&OnLink| !stands_for_all(n.prefix, addr);
        let (hosts, others): (Vec<&OnLink>, Vec<&OnLink>) = covering.partition(is_host);
        (hosts.iter()).any(|h| others.iter().all(|o| o.index != h.index))
    }

    /// The address of the other kind on the interface that has `ours`.
    ///
    /// Time: O(1).
    fn other_addr(&self, ours: IpAddr) -> Option<IpAddr> {
        let interface = self.interfaces.get(&ours.to_canonical())?;
        let wanted = (*interface, !ours.to_canonical().is_ipv6());
        self.chosen.get(&wanted).copied()
    }

    /// Remove the route with `prefix` and `metric`, if there is one.
    ///
    /// Time: O(log n).
    pub(crate) fn remove(&mut self, prefix: Prefix, metric: u32) {
        self.family(prefix).remove(prefix, metric);
    }

    /// The route `addr` matches: the longest prefix that covers it (RFC
    /// 4271 §9.1.2.1 1)), and of that prefix's routes our own, or else one that another protocol
    /// has found and that no other in the table goes before, or else the lowest metric, as the
    /// kernel chooses; with what it costs to go by it.
    ///
    /// Time: O(w log n), w the prefix lengths in use, at most 33 or 129.
    pub(crate) fn lookup(&self, addr: IpAddr) -> Option<(Prefix, u32, Via)> {
        let default = || {
            let prefix = Prefix::new(addr, 0).filter(|_| self.through_default)?;
            let route = self.route(prefix)?;
            Some((prefix, route.metric, route.via))
        };
        // NOTE(interop): the router of a static route is a neighbor on that network, as in BIRD,
        // whatever else is said of its address.
        if let Some((prefix, (via, cost))) = self.placed.lookup(addr) {
            return Some((prefix, cost, via));
        }
        let is_neighbor = self.gateways.contains(&addr);
        let kernels = if is_neighbor {
            self.lookup_kernel(addr)
        } else {
            self.lookup_lit(addr)
        };
        let kernels = kernels.or_else(default);
        // Another router may tell of a network that it shares with us, but what is on it is
        // reached there.
        let is_ours = |via: &Via| matches!(via, Via::Unicast { gateway: None, .. });
        if is_neighbor && (kernels.as_ref()).is_some_and(|(_, _, via)| is_ours(via)) {
            return kernels.map(|(p, _, via)| (p, 0, via));
        }
        let kernels = kernels.map(|(p, metric, via)| (p, (via, self.cost(metric, &via))));
        let mut best: Option<(Prefix, (Via, u32))> = None;
        let own = [&self.routers, &self.own, &self.learned].map(|w| w.lookup(addr));
        for found in own.into_iter().chain([kernels]).flatten() {
            if best.is_none_or(|(p, _)| p.prefix_len() < found.0.prefix_len()) {
                best = Some(found);
            }
        }
        best.map(|(p, (via, cost))| (p, cost, via))
    }

    /// What it costs to go by a route of the kernel with `metric`.
    const fn cost(&self, metric: u32, via: &Via) -> u32 {
        let is_far = matches!(
            via,
            Via::Unicast {
                gateway: Some(_),
                ..
            }
        );
        match self.igp_cost {
            IgpCost::KernelMetric if is_far => metric,
            IgpCost::Learned if is_far => UNKNOWN_COST,
            _ => 0,
        }
    }

    /// The route that the kernel uses to `prefix` itself.
    ///
    /// Time: O(log n).
    fn route(&self, prefix: Prefix) -> Option<&KernelRoute> {
        let family = match prefix {
            Prefix::V4 { .. } => &self.v4,
            Prefix::V6 { .. } => &self.v6,
            Prefix::Object(_) => return None,
        };
        family.routes.get(&prefix)?.first()
    }

    /// The kernel's route that `addr` matches, with its metric; not a default route, which
    /// matches everything.
    ///
    /// Time: O(w log n), w the prefix lengths in use.
    pub(crate) fn lookup_kernel(&self, addr: IpAddr) -> Option<(Prefix, u32, Via)> {
        match addr {
            IpAddr::V4(_) => self.v4.lookup(addr, 32),
            IpAddr::V6(_) => self.v6.lookup(addr, 128),
        }
    }

    /// The same without the networks that are as if they were not there.
    ///
    /// Time: as [`Kernel::lookup_kernel`].
    fn lookup_lit(&self, addr: IpAddr) -> Option<(Prefix, u32, Via)> {
        let mut found = self.lookup_kernel(addr)?;
        loop {
            let (prefix, _, via) = found;
            let is_unlit = match via {
                Via::Unicast {
                    gateway: None, oif, ..
                } => self.unlit.contains(&(prefix, oif)),
                _ => false,
            };
            if !is_unlit {
                return Some(found);
            }
            let shorter = prefix.prefix_len().checked_sub(1)?;
            found = match addr {
                IpAddr::V4(_) => self.v4.lookup(addr, shorter),
                IpAddr::V6(_) => self.v6.lookup(addr, shorter),
            }?;
        }
    }

    /// Where a static route that goes `way` sends packets now, if it is of use.
    fn via(&self, way: &Way, names: &HashMap<u32, String>) -> Option<Via> {
        let to = |gateway, oif| Via::Unicast {
            gateway,
            oif,
            onlink: false,
            labels: Stack::default(),
        };
        let on_link = |a| match self.lookup_kernel(a)?.2 {
            Via::Unicast {
                gateway: None, oif, ..
            } => Some(oif),
            _ => None,
        };
        match way {
            Way::Gateway(a) => Some(to(Some(*a), on_link(*a)?)),
            Way::Recursive(a) => match self.lookup_kernel(*a)?.2 {
                Via::Unicast { gateway, oif, .. } => Some(to(Some(gateway.unwrap_or(*a)), oif)),
                Via::Unreachable => None,
            },
            Way::Link(name) => {
                let (oif, _) = names.iter().find(|(_, n)| *n == name)?;
                (self.faults.get(oif) != Some(&Fault::Down)).then(|| to(None, *oif))
            }
            Way::At { router, onlink, .. } if self.goes(way, names) => Some(Via::Unicast {
                gateway: Some(*router),
                oif: self.interface_of(way, names)?,
                onlink: *onlink,
                labels: Stack::default(),
            }),
            Way::At { .. } => None,
            Way::Lit(inner) | Way::Alive(inner) => {
                let via = self.via(inner, names)?;
                self.goes(way, names).then_some(via)
            }
            Way::Drop(_) => Some(Via::Unreachable),
            Way::Labeled(way, labels) => match self.via(way, names)? {
                Via::Unicast {
                    gateway,
                    oif,
                    onlink,
                    labels: outer,
                } => Some(Via::Unicast {
                    gateway,
                    oif,
                    onlink,
                    labels: labels.within(&outer)?,
                }),
                Via::Unreachable => None,
            },
            Way::Several(all) => all.iter().find_map(|(way, _)| self.via(way, names)),
        }
    }

    /// Whether a static route can go `way` now.
    fn goes(&self, way: &Way, names: &HashMap<u32, String>) -> bool {
        let is_up = |oif| self.faults.get(&oif) != Some(&Fault::Down);
        match way {
            Way::Lit(way) => {
                let is_lit = |oif| !self.faults.contains_key(&oif);
                self.goes(way, names) && self.interface_of(way, names).is_none_or(is_lit)
            }
            Way::Alive(way) => {
                let goes = |way: &Way| self.goes(way, names);
                let routers = way.gateways(goes).into_iter();
                let placed = way.placed().into_iter().filter_map(Way::router);
                goes(way) && routers.chain(placed).all(|a| self.alive.contains(&a))
            }
            Way::Labeled(way, _) => self.goes(way, names),
            Way::Gateway(_) | Way::Link(_) => self.interface_of(way, names).is_some_and(is_up),
            Way::At { router, onlink, .. } => {
                let is_its = |oif| {
                    self.networks
                        .iter()
                        .any(|n| n.index == oif && n.prefix.covers(*router) && n.addr != *router)
                };
                let on = self.interface_of(way, names).filter(|oif| is_up(*oif));
                on.is_some_and(|oif| *onlink || is_its(oif))
            }
            Way::Recursive(_) | Way::Drop(_) => true,
            Way::Several(all) => all.iter().any(|(way, _)| self.goes(way, names)),
        }
    }

    /// The interface that a static route which goes `way` leads to, if the way says it or the
    /// router is on a network of ours.
    fn interface_of(&self, way: &Way, names: &HashMap<u32, String>) -> Option<u32> {
        let called = |name: &str| names.iter().find(|(_, n)| *n == name).map(|(i, _)| *i);
        match way {
            Way::Gateway(a) => match scope::interface(*a) {
                Some(name) => called(&name),
                None => match self.lookup_kernel(*a)?.2 {
                    Via::Unicast {
                        gateway: None, oif, ..
                    } => Some(oif),
                    _ => None,
                },
            },
            Way::Link(name)
            | Way::At {
                interface: name, ..
            } => called(name),
            Way::Labeled(way, _) | Way::Lit(way) | Way::Alive(way) => self.interface_of(way, names),
            Way::Recursive(_) | Way::Drop(_) | Way::Several(_) => None,
        }
    }

    /// What `addr` resolves to: nothing when it is an address of ours or
    /// (an IPv4-mapped IPv6 one holding one included); unresolved when no
    /// route covers it or the
    /// one that does forwards nothing; else through the route's gateway,
    /// the immediate next hop, or `addr` itself for a connected or device
    /// route, on the route's interface. An IPv6 route's link-local
    /// gateway comes with the interface it is on, which is what makes it
    /// usable; the labels that the route puts on packets go around those of `to`;
    /// a gateway the route has `onlink` goes on with it, which the
    /// kernel needs of a gateway no route covers. The next hop itself, on
    /// a connected or device route, is covered by that route.
    ///
    /// Time: O(w log n), as [`Kernel::lookup`].
    pub(crate) fn resolve(&self, to: Target) -> Resolution {
        let addr = to.reached_at();
        if self.ours.contains(&addr.to_canonical()) {
            return Resolution::Ours;
        }
        match self.lookup(addr) {
            Some((
                through,
                cost,
                Via::Unicast {
                    gateway,
                    oif,
                    onlink,
                    labels,
                },
            )) => Resolution::Resolved {
                hop: Hop {
                    gateway: gateway.unwrap_or(addr),
                    oif: Some(oif),
                    // An IPv4 neighbor of an IPv6 route: the kernel looks for a way there
                    // among IPv6 routes, unless it is told that there is one.
                    onlink: onlink && gateway.is_some() || to.addr.is_ipv6() && addr.is_ipv4(),
                    encap: match to.encap {
                        // The kernel finds the way to the SID by itself.
                        sid @ Encap::Srv6(_) => sid,
                        Encap::None if labels.is_empty() => Encap::None,
                        Encap::None => Encap::Mpls(labels),
                        // Too many are no path.
                        Encap::Mpls(own) => match own.within(&labels) {
                            Some(all) => Encap::Mpls(all),
                            None => return Resolution::Unresolved,
                        },
                    },
                    source: None,
                    metric: None,
                },
                through: Some(through),
                cost,
            },
            Some((_, _, Via::Unreachable)) | None => Resolution::Unresolved,
        }
    }

    /// Our link-local address on the network that `ours` and `peer` share, if
    /// they share one.
    ///
    /// Time: O(l), l the link-local addresses.
    pub(crate) fn link_local(&self, ours: IpAddr, peer: IpAddr) -> Option<Ipv6Addr> {
        match self.lookup(peer)? {
            (
                net,
                _,
                Via::Unicast {
                    gateway: None, oif, ..
                },
            ) if net.covers(ours) => self.link_locals.get(&oif).copied(),
            _ => None,
        }
    }

    /// The interface that `peer` is on the network of, if it is on one.
    ///
    /// Time: O(1).
    pub(crate) fn interface(&self, peer: IpAddr) -> Option<u32> {
        match self.lookup_kernel(peer)?.2 {
            Via::Unicast {
                gateway: None, oif, ..
            } => Some(oif),
            _ => None,
        }
    }

    /// Routes held.
    ///
    /// Time: O(n), n the kernel's routes.
    pub(crate) fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

/// A set of destinations kept as a sorted base and logs of what was added
/// and removed since: adding or removing one costs a push, where a B-tree
/// insert would cost a descent of a tree as large as the table, cache
/// misses included, for every route that comes. The set is read only when
/// its next hop's resolution changes, rarely, and is sorted then; the logs
/// are folded in, at the end of an input, once they are a quarter of the
/// set, which bounds the memory they take.
///
/// The callers add a destination only when it is not a member and remove
/// it only when it is: they know from the destination's routes. So a
/// destination's count, in the base plus added minus removed, is 0 or 1.
#[derive(Clone, Debug)]
struct Members<K> {
    /// The members when the logs were last folded in, sorted, each once.
    base: Sorted<K>,
    /// Added since, in order.
    added: Vec<K>,
    /// Removed since, in order.
    removed: Vec<K>,
}

impl<K> Default for Members<K> {
    fn default() -> Self {
        Members {
            base: Sorted::default(),
            added: Vec::new(),
            removed: Vec::new(),
        }
    }
}

impl<K: Listed> Members<K> {
    fn insert(&mut self, k: K) {
        self.added.push(k);
    }

    fn remove(&mut self, k: K) {
        self.removed.push(k);
    }

    /// Whether the logs are a quarter of the set or more, and worth
    /// folding in.
    fn untidy(&self) -> bool {
        self.added.len() + self.removed.len() > self.base.len() / 4 + 64
    }

    /// Fold the logs into the base: the members and those added since, less one of each
    /// pair a removal cancels.
    fn compact(&mut self) {
        if self.added.is_empty() && self.removed.is_empty() {
            return;
        }
        self.added.sort_unstable();
        self.removed.sort_unstable();
        self.base = self.base.merged(&self.added, &self.removed);
        // Their room goes too: a table's load would otherwise keep it.
        self.added = Vec::new();
        self.removed = Vec::new();
    }

    /// The members, in order, each once.
    fn members(&mut self) -> impl Iterator<Item = K> + '_ {
        self.compact();
        self.base.iter()
    }

    /// The members, in order, without folding the logs in.
    #[cfg(test)]
    fn snapshot(&self) -> Vec<K> {
        let mut copy = self.clone();
        copy.members().collect()
    }
}

/// From how many destinations on a next hop may have no list of them.
const LEAST: usize = if cfg!(test) { 2 } else { 1024 };

/// One with more than one in so many of all destinations has none.
const SHARE: usize = if cfg!(test) { 2 } else { 16 };

/// The destinations of one kind of address with a route through a next hop, as [`Members`], unless
/// they are many of all there are. Of these a list would have the table over again, for each
/// neighbor with all of it, and nobody asks for it but when the way to the next hop changes: then
/// a look at the whole table finds each of them in [`SHARE`] looks, or twice that many, on
/// average.
#[derive(Debug)]
struct Through<K> {
    count: usize,
    list: Option<Members<K>>,
}

impl<K> Default for Through<K> {
    fn default() -> Self {
        Through {
            count: 0,
            list: Some(Members::default()),
        }
    }
}

impl<K: Listed> Through<K> {
    /// What the list takes, if there is one.
    fn octets(&self) -> usize {
        self.list.as_ref().map_or(0, |l| {
            let logs = room::<K>(l.added.capacity()) + room::<K>(l.removed.capacity());
            block(l.base.heap_bytes()) + logs
        })
    }

    fn insert(&mut self, k: K) {
        self.count += 1;
        if let Some(list) = &mut self.list {
            list.insert(k);
        }
    }

    fn remove(&mut self, k: K) {
        self.count = self.count.saturating_sub(1);
        if let Some(list) = &mut self.list {
            list.remove(k);
        }
    }

    /// The end of an input, with `all` destinations in the tables.
    ///
    /// Time: O(1) amortized for each destination that came or went.
    fn settle(&mut self, all: usize) {
        if self.count >= LEAST && self.count > all / SHARE {
            self.list = None;
        }
        match &mut self.list {
            Some(list) if list.untidy() => list.compact(),
            // Nothing to look for in the tables.
            list @ None if self.count == 0 => *list = Some(Members::default()),
            _ => {}
        }
    }

    /// Whether there should be a list again.
    fn wants_list(&self, all: usize) -> bool {
        self.list.is_none() && self.count <= all / SHARE / 2
    }

    fn relist(&mut self, sorted: &[K]) {
        let mut list = Members::default();
        list.base = list.base.merged(sorted, &[]);
        self.list = Some(list);
    }
}

/// Prefixes, to ask of many addresses whether one of them covers it.
pub(crate) enum Covering<'a> {
    Few(&'a [Prefix]),
    Many(PrefixSet),
}

impl<'a> Covering<'a> {
    /// Time: O(n), n of them.
    pub(crate) fn new(prefixes: &'a [Prefix]) -> Covering<'a> {
        if prefixes.len() <= 8 {
            Covering::Few(prefixes)
        } else {
            Covering::Many(prefixes.iter().copied().collect())
        }
    }

    /// Time: O(w), w the prefix lengths among them.
    pub(crate) fn covers(&self, addr: IpAddr) -> bool {
        match self {
            Covering::Few(all) => {
                let is = |p: &Prefix| Prefix::new(addr, p.prefix_len()) == Some(*p);
                all.iter().any(is)
            }
            Covering::Many(set) => set.covers(Prefix::host(addr)),
        }
    }
}

/// The destinations found in the tables for next hops without a list ([`NextHops::seek`]).
pub(crate) struct Sought {
    /// By slot, whether it is one of them.
    slots: Vec<bool>,
    /// For those that are to have lists again, what these are of.
    lists: HashMap<u32, (Vec<Ipv4Key>, Vec<Prefix>)>,
}

/// What the tests' check counts for a next hop: its routes and the IPv4
/// and IPv6 destinations they are routes to.
#[cfg(test)]
pub(crate) type Uses = (
    u32,
    std::collections::BTreeSet<Ipv4Key>,
    std::collections::BTreeSet<Prefix>,
);

/// One next hop in use.
#[derive(Debug)]
struct Tracked {
    to: Target,
    /// Our label for what is sent there.
    label: Option<Label>,
    resolution: Resolution,
    /// Whether it is on a network of ours ([`Kernel::is_near`]).
    is_near: bool,
    /// The resolution that the input being handled replaced, for
    /// [`NextHops::hop_before`].
    before: Option<Resolution>,
    /// Whether it is in [`NextHops::changed`].
    changed: bool,
    /// Routes in the Adj-RIBs-In with it, held ones included.
    routes: u32,
    /// The IPv4 destinations with such a route.
    v4: Through<Ipv4Key>,
    /// The IPv6 destinations with such a route.
    v6: Through<Prefix>,
}

impl Tracked {
    /// `prefix` becomes a destination with a route through the next hop.
    fn join(&mut self, prefix: Prefix) {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.insert(k),
            None => self.v6.insert(prefix),
        }
    }

    /// `prefix` is no longer one.
    fn leave(&mut self, prefix: Prefix) {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.remove(k),
            None => self.v6.remove(prefix),
        }
    }
}

/// The next hops the RIB's routes use, each with its resolution and the
/// destinations that have a route with it (`NextHops::link`), and the copy
/// of the kernel's table they resolve against.
///
/// Every route in the Adj-RIBs-In, held or not, counts under the next hop
/// of its current attributes (after import policy; the global address for
/// IPv6): the index needs to know nothing of why a route is held, and a
/// route an RPKI hold releases already sits in it.
#[derive(Debug, Default)]
pub(crate) struct NextHops {
    /// `None`: no table given, every next hop resolves to itself.
    kernel: Option<Kernel>,
    /// The main table, of a VRF ([`KernelTable::Core`]).
    core: Option<Kernel>,
    /// Where the costs come from, also before there is a table.
    igp_cost: IgpCost,
    /// Whether a next hop may resolve through a default route.
    through_default: bool,
    /// Interface names by index.
    names: HashMap<u32, String>,
    /// Our own static routes that go somewhere.
    ways: Vec<(Prefix, Way)>,
    /// The next hops, by slot; a free slot is reused.
    slots: Vec<Option<Tracked>>,
    index: HashMap<Target, u32>,
    free: Vec<u32>,
    /// The labels to give; none unless the RIB has some of its own.
    labels: Labels,
    /// Those that routes of the protocols of a file in BIRD's language have.
    pub(crate) fecs: Fecs,
    /// The time of the input before, for them.
    at: Option<Instant>,
    /// The slots used last, by [`recent_at`] of their address: the routes of
    /// one UPDATE share their next hop, and those of a table come from a few
    /// peers, so most lookups end here without hashing.
    recent: [u32; RECENT],
    /// Slots whose route count fell to zero during the input, removed at
    /// its end ([`NextHops::settle`]) if still unused: an UPDATE that
    /// replaces every route of a next hop does not drop and resolve it
    /// again per route.
    zeroed: Vec<u32>,
    /// Slots whose destinations or resolution the input changed, each once
    /// ([`Tracked::changed`]).
    changed: Vec<u32>,
    /// The attributes of the routes in the tables, which say what next hops
    /// they have.
    pub(crate) pool: AttrPool,
}

impl NextHops {
    /// The next hops in use, and what they take.
    ///
    /// Time: O(h), h the next hops.
    pub(crate) fn memory(&self) -> Use {
        let lists = self.slots.iter().flatten();
        let lists: usize = lists.map(|t| t.v4.octets() + t.v6.octets()).sum();
        Use {
            count: self.index.len(),
            octets: lists
                + room::<Option<Tracked>>(self.slots.capacity())
                + self.index.capacity() * (size_of::<(Target, u32)>() + 1),
        }
    }
}

/// `addr` as the prefixes that cover it alone, as it is and as the
/// IPv4-mapped IPv6 address (RFC 4291 §2.5.5.2).
fn hosts(addr: IpAddr) -> impl Iterator<Item = Prefix> {
    let mapped = match addr {
        IpAddr::V4(a) => Prefix::new(IpAddr::V6(a.to_ipv6_mapped()), 128),
        IpAddr::V6(_) => Prefix::new(addr.to_canonical(), 32),
    };
    let own = Prefix::new(addr, if addr.is_ipv4() { 32 } else { 128 });
    own.into_iter().chain(mapped)
}

/// How many next hops [`NextHops::recent`] remembers.
const RECENT: usize = 32;

/// Where it remembers `addr`.
fn recent_at(addr: IpAddr) -> usize {
    let last = match addr {
        IpAddr::V4(a) => a.octets()[3],
        IpAddr::V6(a) => a.octets()[15],
    };
    usize::from(last) % RECENT
}

fn at(slot: u32) -> usize {
    // invariant: slots are Vec indices.
    usize::try_from(slot).unwrap()
}

impl NextHops {
    /// What `addr` resolves to against the copy, or to itself without
    /// one.
    fn resolve(&self, to: Target) -> Resolution {
        let addr = to.addr;
        if to.encap != Encap::None {
            let kernel = self.core.as_ref().or(self.kernel.as_ref());
            let mut found = kernel.map_or(Resolution::Unresolved, |k| k.resolve(to));
            if let (Resolution::Resolved { hop, .. }, Some(_)) = (&mut found, &self.core) {
                // The interface is not one of the VRF's: only where the kernel is told so
                // does it look for the gateway beyond the table that the route is in.
                hop.onlink = true;
            }
            return found;
        }
        if addr == KERNELS {
            return Resolution::Kernel;
        }
        if let Some(drops) = Hop::DROPS.iter().find(|d| d.gateway == addr) {
            // Whatever the kernel has: there is nothing to reach.
            return Resolution::Resolved {
                hop: *drops,
                through: None,
                cost: 0,
            };
        }
        if let Some(name) = scope::interface(addr) {
            // The interface is all there is to find.
            let oif = (self.names.iter()).find_map(|(i, n)| (*n == name).then_some(*i));
            return match oif {
                None => Resolution::Unresolved,
                oif @ Some(_) => Resolution::Resolved {
                    hop: Hop {
                        gateway: scope::raw(addr),
                        oif,
                        onlink: false,
                        encap: Encap::None,
                        source: None,
                        metric: None,
                    },
                    through: None,
                    cost: 0,
                },
            };
        }
        match &self.kernel {
            Some(k) => k.resolve(to),
            None => Resolution::Resolved {
                hop: Hop {
                    gateway: addr,
                    oif: None,
                    onlink: false,
                    encap: Encap::None,
                    source: None,
                    metric: None,
                },
                through: None,
                cost: 0,
            },
        }
    }

    /// The slot of `addr`, if it is tracked: the one used last, which the
    /// routes of an UPDATE and the FIB changes they make share, without
    /// hashing.
    fn find(&self, to: Target) -> Option<u32> {
        // A slot may be another address's by now.
        let s = self.recent[recent_at(to.addr)];
        match self.slots.get(at(s)) {
            Some(Some(t)) if t.to == to => Some(s),
            _ => self.index.get(&to).copied(),
        }
    }

    /// What `to` resolves to, if a route has it.
    ///
    /// Time: O(1).
    pub(crate) fn hop_to(&self, to: Target) -> Option<Hop> {
        self.tracked(to)?.resolution.hop()
    }

    fn tracked(&self, to: Target) -> Option<&Tracked> {
        self.slots[at(self.find(to)?)].as_ref()
    }

    /// The slot of `addr`, tracked from now on, resolved when first seen.
    fn slot(&mut self, to: Target) -> u32 {
        let s = if let Some(s) = self.find(to) {
            s
        } else {
            let resolution = self.resolve(to);
            let label = self.label_for(to, &resolution);
            if let Some(own) = to.label {
                self.fecs.count(own, true);
            }
            let tracked = Tracked {
                to,
                label,
                resolution,
                is_near: self.is_near(to),
                before: None,
                changed: false,
                routes: 0,
                v4: Through::default(),
                v6: Through::default(),
            };
            let s = if let Some(s) = self.free.pop() {
                self.slots[at(s)] = Some(tracked);
                s
            } else {
                self.slots.push(Some(tracked));
                // invariant: fewer than 2^32 next hops.
                u32::try_from(self.slots.len() - 1).unwrap()
            };
            self.index.insert(to, s);
            // Unused until a route links it: removed at the end of the
            // input if none does.
            self.zeroed.push(s);
            s
        };
        self.recent[recent_at(to.addr)] = s;
        s
    }

    /// A label for the next hop `to`, if we give any, which leads to where it resolves.
    fn label_for(&mut self, to: Target, resolution: &Resolution) -> Option<Label> {
        if to.addr == KERNELS || Hop::DROPS.iter().any(|d| d.gateway == to.addr) {
            return None;
        }
        let label = self.labels.take(self.at)?;
        self.labels.changes.push((label, resolution.hop()));
        Some(label)
    }

    /// Give labels of `range` to the next hops, from the first route on.
    ///
    /// Time: O(1).
    pub(crate) fn set_labels(&mut self, range: RangeInclusive<Label>) {
        self.labels = Labels::new(range);
    }

    /// Our label for what is sent to `to`.
    ///
    /// Time: O(1).
    pub(crate) fn label(&self, to: Target) -> Option<Label> {
        self.tracked(to)?.label
    }

    /// Which labels lead elsewhere than before, or nowhere, and whether there were too few of
    /// them, since this was last asked.
    ///
    /// Time: O(1).
    pub(crate) fn label_changes(&mut self) -> (Vec<(Label, Option<Hop>)>, bool) {
        let wanting = std::mem::take(&mut self.labels.wanting);
        (std::mem::take(&mut self.labels.changes), wanting)
    }

    fn get_mut(&mut self, slot: u32) -> &mut Tracked {
        // invariant: slots handed out by `slot` are occupied until
        // `settle` frees them.
        self.slots[at(slot)].as_mut().unwrap()
    }

    /// A route with next hop `addr` came to `prefix`, `first` there with
    /// it: then the destination becomes one of the next hop's.
    ///
    /// Time: O(1) amortized.
    pub(crate) fn link(&mut self, to: Target, prefix: Prefix, first: bool) {
        let s = self.slot(to);
        let t = self.get_mut(s);
        t.routes += 1;
        if first {
            t.join(prefix);
            self.changed(s);
        }
    }

    /// A route with next hop `addr` left `prefix`, the `last` there with
    /// it: then the destination stops being one of the next hop's. While
    /// another route there has it, as when two peers pass on one next hop,
    /// it stays.
    ///
    /// Time: O(1) amortized.
    pub(crate) fn unlink(&mut self, to: Target, prefix: Prefix, last: bool) {
        let Some(s) = self.find(to) else {
            return;
        };
        self.recent[recent_at(to.addr)] = s;
        self.unlink_at(s, prefix, last);
    }

    /// [`NextHops::unlink`] for the next hop at slot `s`.
    fn unlink_at(&mut self, s: u32, prefix: Prefix, last: bool) {
        let t = self.get_mut(s);
        t.routes = t.routes.saturating_sub(1);
        let unused = t.routes == 0;
        if last {
            t.leave(prefix);
            self.changed(s);
        }
        if unused {
            self.zeroed.push(s);
        }
    }

    /// `route` as the tables hold it, one of the peer `from`.
    ///
    /// Time: O(1), or as [`Candidate::neighbor_as`](crate::decision::Candidate).
    pub(crate) fn pack(&mut self, route: &Route, from: &Neighbor) -> Packed {
        let hop = self.find(route.next_hop());
        self.pool
            .pack(route, hop, from.is_neighbor_as(&route.attrs))
    }

    /// Take the route at `i` out of `dest`, the destination of `prefix`, and note
    /// it here.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn take(&mut self, prefix: Prefix, dest: &mut DestMut<'_>, i: usize) -> Route {
        let removed = self.pool.unpack(dest.remove(i));
        let key = removed.next_hop();
        let last = !dest.has_next_hop(&self.pool, key, None);
        self.unlink(key, prefix, last);
        removed
    }

    /// [`NextHops::take`] for a route that nobody asks about any more, from a
    /// destination where a MED may make a difference if `meds`: it is given back only where it was the last with its attributes, which the caller is to
    /// release. The attributes of the others are not looked at.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn forget(
        &mut self,
        prefix: Prefix,
        dest: &mut DestMut<'_>,
        i: usize,
        meds: bool,
    ) -> Option<Route> {
        let (Some(hop), true) = self.pool.hop(dest.route(i)) else {
            let ranked = dest.ranked() && i > 1 && !meds;
            let route = self.take(prefix, dest, i);
            dest.set_ranked(ranked || dest.ranked());
            return Some(route);
        };
        let gone = dest.remove_where(i, meds);
        let last = !dest.shares_next_hop(&self.pool, &gone);
        self.pool.drop_one(gone);
        self.unlink_at(hop, prefix, last);
        None
    }

    /// Why a route from the peer `info` with next hop `addr` is held, if it
    /// is: the next hop does not resolve, or the peer is one IP hop away and
    /// it is neither the peer's address nor on a network we are on.
    ///
    /// RFC 4271 §6.3 b): "In the case of an EBGP, where the sender and
    /// receiver are one IP hop away from each other, either the IP address in
    /// the `NEXT_HOP` MUST be the sender's IP address that is used to
    /// establish the BGP connection, or the interface associated with the
    /// `NEXT_HOP` IP address MUST share a common subnet with the receiving BGP
    /// speaker." So a route of the kernel's that leads to an interface is not enough.
    ///
    /// NOTE(interop): any subnet of ours will do, as in the text and in
    /// BIRD, not only the one the session is on.
    ///
    /// For others, a route that covers its own next hop is held where it is more specific than
    /// the one that the next hop resolves through ([`would_hide`]). One from a neighbor one hop
    /// away is as good as one that names the interface (§9.1.2.1 2)), as in BIRD.
    ///
    /// Time: O(1), and as [`Kernel::lookup`] the first time.
    pub(crate) fn holds(&mut self, to: Target, prefix: Prefix, info: &PeerInfo) -> Option<Held> {
        let s = self.slot(to);
        // Not a copy, which is some size.
        let Tracked {
            resolution,
            is_near,
            ..
        } = self.get_mut(s);
        if matches!(resolution, Resolution::Kernel) {
            return None;
        }
        if !resolution.is_resolved() {
            return Some(Held::NextHop);
        }
        if info.options.on_link_next_hops {
            let on_link = *is_near || to.addr.to_canonical() == info.addr.to_canonical();
            return (!on_link).then_some(Held::OffLink);
        }
        would_hide(prefix, to, resolution).then_some(Held::NextHop)
    }

    /// [`NextHops::holds`] for a route with `attrs`: one that needs no way to its next hop is
    /// held for the want of one only where the peer has to be its next hop's neighbor.
    ///
    /// Time: as there.
    pub(crate) fn holds_route(
        &mut self,
        attrs: &AttrSet,
        prefix: Prefix,
        info: &PeerInfo,
    ) -> Option<Held> {
        let held = self.holds(attrs.target(), prefix, info);
        held.filter(|_| !attrs.forward().is_loose() || info.options.on_link_next_hops)
    }

    /// The route from `info` to `to`, its destination and its number there, with `attrs` as
    /// import policy leaves them, with its label, if it is to have one ([`crate::fec`]); `None`
    /// if there is none for it.
    ///
    /// Time: O(1) amortized, and as interning.
    pub(crate) fn labeled(
        &mut self,
        info: &PeerInfo,
        to: (AddressFamily, Prefix, u32),
        attrs: Arc<AttrSet>,
    ) -> Option<Arc<AttrSet>> {
        let says = attrs
            .extra()
            .and_then(|e| Some((e.label.policy?, e.source)));
        let Some((policy, source)) = says.filter(|_| !self.fecs.is_empty()) else {
            return Some(attrs);
        };
        let Some(by) = self.fecs.labeler(info.addr, source) else {
            return Some(attrs);
        };
        let vrf = (policy == LabelPolicy::Vrf).then(|| self.vrf_of(by));
        let mut with = attrs.unpack();
        let given = self.fecs.give((by, to), vrf.flatten().as_ref(), &mut with);
        self.pool.release(attrs);
        given.then(|| self.pool.intern(with))
    }

    /// The hop into the VRF of the labeler `by`, if it has one and that is there.
    ///
    /// Time: O(i), i the interfaces.
    fn vrf_of(&self, by: usize) -> Option<Arc<[Weighted]>> {
        let hop = self.link_to(self.fecs.vrf(by)?)?;
        Some([Weighted { hop, weight: 1 }].into())
    }

    /// The hop to the link of the interface called `name`, if there is one.
    ///
    /// Time: O(i), i the interfaces.
    pub(crate) fn link_to(&self, name: &str) -> Option<Hop> {
        let (oif, _) = self.names.iter().find(|(_, n)| *n == name)?;
        Some(self.learned_hop(None, *oif))
    }

    /// One route more, or fewer, with next hop `addr`.
    ///
    /// Time: O(1).
    pub(crate) fn count(&mut self, to: Target, more: bool) {
        let s = if more {
            self.slot(to)
        } else {
            let Some(s) = self.find(to) else {
                return;
            };
            self.recent[recent_at(to.addr)] = s;
            s
        };
        let t = self.get_mut(s);
        if more {
            t.routes += 1;
        } else {
            t.routes = t.routes.saturating_sub(1);
            if t.routes == 0 {
                self.zeroed.push(s);
            }
        }
    }

    /// `prefix` becomes, or stops being, a destination with a route through
    /// `addr`.
    fn mark(&mut self, to: Target, prefix: Prefix, member: bool) {
        let s = if member {
            self.slot(to)
        } else {
            let Some(s) = self.find(to) else {
                return;
            };
            s
        };
        let t = self.get_mut(s);
        if member {
            t.join(prefix);
        } else {
            t.leave(prefix);
        }
        self.changed(s);
    }

    /// The input changed the next hop at `slot`.
    fn changed(&mut self, slot: u32) {
        let t = self.get_mut(slot);
        if !std::mem::replace(&mut t.changed, true) {
            self.changed.push(slot);
        }
    }

    /// The resolution `addr` had before the input, if that changed it.
    fn before(&self, to: Target) -> Option<Resolution> {
        // Most inputs change none.
        if self.changed.is_empty() {
            return None;
        }
        self.tracked(to)?.before
    }

    /// The routes of `prefix` were judged again, and some changed next hop
    /// (counted with [`NextHops::count`]): `before` are the next hops they
    /// had, one per route, and `dest` has the routes now. A destination is
    /// a next hop's while one of its routes has it.
    ///
    /// Time: O(k²), k the routes to the destination, for a change of policy
    /// or validation.
    pub(crate) fn remark(&mut self, prefix: Prefix, before: &[Target], dest: Dest<'_>) {
        for (i, (r, _)) in dest.iter().enumerate() {
            let k = self.pool.next_hop(r);
            let mut others = dest.iter().take(i);
            if !others.any(|(o, _)| self.pool.next_hop(o) == k) && !before.contains(&k) {
                self.mark(k, prefix, true);
            }
        }
        for (i, &k) in before.iter().enumerate() {
            if !before[..i].contains(&k) && !dest.has_next_hop(&self.pool, k, None) {
                self.mark(k, prefix, false);
            }
        }
    }

    /// The best route of `dest`, for the FIB and the peers ([`AttrPool::used`]).
    ///
    /// Time: O(1).
    pub(crate) fn best(&self, dest: Dest<'_>) -> Option<Route> {
        dest.best().map(|r| self.pool.used(r))
    }

    /// The hop of `addr` now, if it resolves.
    ///
    /// Time: O(1).
    pub(crate) fn current_hop(&self, to: Target) -> Option<Hop> {
        match self.tracked(to) {
            Some(t) => t.resolution.hop(),
            None => self.resolve(to).hop(),
        }
    }

    /// Where a route to `prefix` with `attrs` goes: to which router, if there is one on the way,
    /// and over which interface, if anywhere.
    ///
    /// Time: O(1), and for a next hop or a network that is new, O(w log n), w the prefix
    /// lengths in use.
    pub(crate) fn way(&self, prefix: Prefix, attrs: &AttrSet) -> (Option<IpAddr>, Option<&str>) {
        let to = match attrs.forward() {
            Forward::NextHop | Forward::Given | Forward::Loose | Forward::Overlay => attrs.target(),
            Forward::Kernel => {
                let kernel = self.kernel.as_ref();
                let found = kernel.and_then(|k| k.lookup_kernel(prefix.addr()));
                if let Some((p, _, Via::Unicast { gateway, oif, .. })) = found
                    && p == prefix
                {
                    return (gateway, self.names.get(&oif).map(String::as_str));
                }
                let name = self.networks_of(prefix).next().map(|(_, name)| name);
                return (None, name);
            }
            Forward::Hops => {
                let hop = came_with(attrs).map(|h| h.first());
                let name = hop.and_then(|h| self.names.get(&h.oif?));
                let router = hop.filter(|h| !h.is_link()).map(|h| h.gateway);
                return (router, name.map(String::as_str));
            }
            _ => return (None, None),
        };
        let resolution = match self.tracked(to) {
            Some(t) => t.resolution.hop(),
            None => self.resolve(to).hop(),
        };
        let Some(hop) = resolution.filter(|h| !h.is_discard()) else {
            return (None, None);
        };
        let name = hop.oif.and_then(|oif| self.names.get(&oif));
        let router = (!hop.is_link()).then_some(hop.gateway);
        (router, name.map(String::as_str))
    }

    /// [`NextHops::current_hop`], remembering the next hop as the one
    /// used last: the FIB changes of an input come a destination after
    /// another, most of them through one next hop.
    ///
    /// Time: O(1).
    pub(crate) fn hop(&mut self, to: Target) -> Option<Hop> {
        match self.find(to) {
            Some(s) => {
                self.recent[recent_at(to.addr)] = s;
                self.slots[at(s)].as_ref().and_then(|t| t.resolution.hop())
            }
            None => self.resolve(to).hop(),
        }
    }

    /// The hop of `addr` before the input being handled changed its
    /// resolution, else now: what the FIB was last given for a route with
    /// it, which a change must name as the one it replaces.
    ///
    /// Time: O(1).
    pub(crate) fn hop_before(&mut self, to: Target) -> Option<Hop> {
        match self.before(to) {
            Some(r) => r.hop(),
            None => self.hop(to),
        }
    }

    /// [`NextHops::cost`] as it was before the input being handled.
    ///
    /// Time: O(1).
    pub(crate) fn cost_before(&self, to: Target) -> u32 {
        match self.before(to) {
            Some(r) => r.cost(),
            None => self.cost(to),
        }
    }

    /// The end of an input: forget the resolutions it replaced, and the
    /// next hops no route uses any more. There are `all` IPv4 destinations in the tables, and
    /// others.
    ///
    /// Time: O(1) amortized for each destination that came or went.
    pub(crate) fn settle(&mut self, now: Instant, all: (usize, usize)) {
        self.at = Some(now);
        for s in self.changed.drain(..) {
            let Some(t) = &mut self.slots[at(s)] else {
                continue;
            };
            t.changed = false;
            t.before = None;
            t.v4.settle(all.0);
            t.v6.settle(all.1);
        }
        for s in self.zeroed.drain(..) {
            let Some(t) = &self.slots[at(s)] else {
                continue;
            };
            if t.routes == 0 {
                self.index.remove(&t.to);
                if let Some(own) = t.to.label {
                    self.fecs.count(own, false);
                }
                if let Some(label) = t.label {
                    self.labels.give_back(label, now);
                }
                self.slots[at(s)] = None;
                self.free.push(s);
            }
        }
    }

    /// Apply `update` to the copy of `table` and resolve again every next hop it may
    /// have changed: all of them for a whole table, else those a changed
    /// prefix covers. The next hops whose resolution moved, in address
    /// order, with how; the resolutions they had are kept until
    /// [`NextHops::settle`]. A change of the kernel route that resolves a
    /// next hop alone, through the same hop, is kept and reported nowhere
    /// but in [`NextHops::reports`].
    ///
    /// Time: O(h), h the next hops in use, for each kernel route that
    /// changed.
    pub(crate) fn update(
        &mut self,
        table: KernelTable,
        update: KernelUpdate,
    ) -> Vec<(Target, Shift)> {
        // The first table, whole or as changes to an empty one, ends the
        // default of every next hop resolving to itself: all of them are
        // resolved again.
        let copy = match table {
            KernelTable::Own => &mut self.kernel,
            KernelTable::Core => &mut self.core,
        };
        let first = copy.is_none();
        let kernel = copy.get_or_insert_default();
        kernel.igp_cost = self.igp_cost;
        kernel.through_default = self.through_default;
        let mut touched: Option<Vec<Prefix>> = (!first).then(Vec::new);
        match update {
            KernelUpdate::Table {
                routes,
                links,
                addresses,
                link_locals,
                networks,
                faults,
            } => {
                kernel.not_of_the_kernel();
                kernel.faults = faults.into_iter().collect();
                kernel.link_locals = link_locals.into_iter().collect();
                kernel.set_networks(networks);
                kernel.ours = addresses.into_iter().map(|a| a.to_canonical()).collect();
                for r in routes {
                    kernel.insert(r);
                }
                self.names = links.into_iter().collect();
                touched = None;
            }
            KernelUpdate::Changes(changes) => {
                for c in changes {
                    match c {
                        KernelChange::Route(r) => {
                            kernel.insert(r);
                            if let Some(t) = &mut touched {
                                t.push(r.prefix);
                            }
                        }
                        KernelChange::Gone { prefix, metric } => {
                            kernel.remove(prefix, metric);
                            if let Some(t) = &mut touched {
                                t.push(prefix);
                            }
                        }
                        KernelChange::Link { index, name } => {
                            self.names.insert(index, name);
                            if let Some(t) = &mut touched {
                                t.push(link_locals());
                            }
                        }
                        KernelChange::LinkGone(index) => {
                            self.names.remove(&index);
                            if let Some(t) = &mut touched {
                                t.push(link_locals());
                            }
                        }
                        KernelChange::LinkLocal(index, addr) => {
                            match addr {
                                Some(addr) => kernel.link_locals.insert(index, addr),
                                None => kernel.link_locals.remove(&index),
                            };
                        }
                        KernelChange::Networks(all) => {
                            let moved = kernel.set_networks(all);
                            if let Some(t) = &mut touched {
                                t.extend(moved);
                            }
                        }
                        KernelChange::Alive(all) => kernel.alive = all.into_iter().collect(),
                        KernelChange::Faults(all) => kernel.faults = all.into_iter().collect(),
                        KernelChange::Address(a) => {
                            kernel.ours.insert(a.to_canonical());
                            if let Some(t) = &mut touched {
                                t.extend(hosts(a));
                            }
                        }
                        KernelChange::AddressGone(a) => {
                            kernel.ours.remove(&a.to_canonical());
                            if let Some(t) = &mut touched {
                                t.extend(hosts(a));
                            }
                        }
                    }
                }
            }
        }
        if table == KernelTable::Own {
            let moved = self.place_ways();
            if let Some(t) = &mut touched {
                t.extend(moved);
            }
        }
        self.resolve_again(table, touched.as_deref())
    }

    /// Have our own static routes to go somewhere be `ways` from now on.
    ///
    /// Time: O(s log n + h), s of them, n the kernel's routes, h the next hops in use.
    pub(crate) fn set_ways(&mut self, ways: Vec<(Prefix, Way)>) -> Vec<(Target, Shift)> {
        self.ways = ways;
        let moved = self.place_ways();
        if moved.is_empty() {
            return Vec::new();
        }
        self.resolve_again(KernelTable::Own, Some(&moved))
    }

    /// The networks on interfaces without a carrier, each with the name of its interface.
    ///
    /// Time: O(n), n the networks, and nothing if every interface has one.
    pub(crate) fn dark_networks(&self) -> impl Iterator<Item = (OnLink, &str)> {
        let kernel = self.kernel.as_ref().filter(|k| !k.faults.is_empty());
        let is_dark = move |n: &OnLink| kernel.is_some_and(|k| k.faults.contains_key(&n.index));
        let all = kernel.is_some().then(|| self.networks());
        all.into_iter().flatten().filter(move |(n, _)| is_dark(n))
    }

    /// Have the networks `unlit`, each with its interface, be as if they were not there.
    ///
    /// Time: O(n + h), n of them, h the next hops in use, if they are others than before.
    pub(crate) fn set_unlit(&mut self, unlit: HashSet<(Prefix, u32)>) -> Vec<(Target, Shift)> {
        let Some(kernel) = self.kernel.as_mut().filter(|k| k.unlit != unlit) else {
            return Vec::new();
        };
        let old = std::mem::replace(&mut kernel.unlit, unlit);
        let moved = old.symmetric_difference(&kernel.unlit).map(|(p, _)| *p);
        let moved: Vec<Prefix> = moved.collect();
        self.resolve_again(KernelTable::Own, Some(&moved))
    }

    /// Whether `interface` has a carrier.
    ///
    /// Time: O(1).
    pub(crate) fn is_lit(&self, interface: u32) -> bool {
        let kernel = self.kernel.as_ref();
        kernel.is_none_or(|k| !k.faults.contains_key(&interface))
    }

    /// Whether a static route can go `way` now.
    ///
    /// Time: as [`Kernel::lookup`].
    pub(crate) fn goes(&self, way: &Way) -> bool {
        let kernel = self.kernel.as_ref();
        kernel.is_none_or(|k| k.goes(way, &self.names))
    }

    /// Find out again where our static routes go; those that go elsewhere than before.
    fn place_ways(&mut self) -> Vec<Prefix> {
        let Some(kernel) = &mut self.kernel else {
            return Vec::new();
        };
        let cost = match kernel.igp_cost {
            IgpCost::Learned => UNKNOWN_COST,
            IgpCost::Off | IgpCost::KernelMetric => 0,
        };
        let via = |(p, way): &(Prefix, Way)| Some((*p, (kernel.via(way, &self.names)?, cost)));
        let own = Ways::of(self.ways.iter().filter_map(via));
        let old = std::mem::replace(&mut kernel.own, own);
        let mut moved = old.others(&kernel.own);
        let goes = |way: &Way| kernel.goes(way, &self.names);
        let gateways = self.ways.iter().flat_map(|(_, way)| way.gateways(goes));
        let gateways = gateways.collect();
        let old = std::mem::replace(&mut kernel.gateways, gateways);
        let others = old.symmetric_difference(&kernel.gateways);
        moved.extend(others.map(|a| Prefix::host(*a)));
        let host = |way: &Way| match way {
            Way::At { router, .. } => {
                Some((Prefix::host(*router), (kernel.via(way, &self.names)?, 0)))
            }
            _ => None,
        };
        let placed = self.ways.iter().flat_map(|(_, way)| way.placed());
        let placed = Ways::of(placed.filter_map(host));
        let old = std::mem::replace(&mut kernel.placed, placed);
        moved.extend(old.others(&kernel.placed));
        moved
    }

    /// Have the routes that another protocol has found lead as `ways` say, without a hop
    /// nowhere: next hops may resolve through them.
    ///
    /// Time: O(n log m + h), n of them, m all there are, h the next hops in use.
    pub(crate) fn set_learned(
        &mut self,
        ways: Vec<(Prefix, Option<LearnedWay>)>,
    ) -> Vec<(Target, Shift)> {
        let Some(kernel) = &mut self.kernel else {
            return Vec::new();
        };
        let mut moved = Vec::new();
        for (prefix, way) in ways {
            let way = way.and_then(|(hop, cost)| {
                let Some(hop) = hop else {
                    return Some((Via::Unreachable, cost));
                };
                let via = Via::Unicast {
                    gateway: (!hop.is_link()).then_some(scope::raw(hop.gateway)),
                    oif: hop.oif?,
                    onlink: false,
                    labels: Stack::default(),
                };
                Some((via, cost))
            });
            if kernel.learned.set(prefix, way) {
                moved.push(prefix);
            }
        }
        if moved.is_empty() {
            return Vec::new();
        }
        self.resolve_again(KernelTable::Own, Some(&moved))
    }

    /// Have `routers` be reached over the interface with that number, or no longer: another
    /// protocol says that they are there. One that is on a network of ours there is reached all
    /// the same.
    ///
    /// NOTE(interop): as BIRD has it, so that routers with addresses that are in no network find
    /// each other, as they do in wireless meshes.
    ///
    /// Time: O(n log m + h), as [`NextHops::set_learned`].
    pub(crate) fn set_routers(
        &mut self,
        routers: Vec<(IpAddr, Option<u32>)>,
    ) -> Vec<(Target, Shift)> {
        let Some(kernel) = &mut self.kernel else {
            return Vec::new();
        };
        let mut moved = Vec::new();
        for (router, oif) in routers {
            let oif = oif.filter(|oif| kernel.interface(router) != Some(*oif));
            let via = oif.map(|oif| Via::Unicast {
                gateway: Some(router),
                oif,
                onlink: true,
                labels: Stack::default(),
            });
            let host = Prefix::host(router);
            if kernel.routers.set(host, via.map(|via| (via, 0))) {
                moved.push(host);
            }
        }
        if moved.is_empty() {
            return Vec::new();
        }
        self.resolve_again(KernelTable::Own, Some(&moved))
    }

    /// The hops of a static route that goes several ways at once, those that there are now.
    ///
    /// Time: O(w log n) for each, as [`Kernel::lookup`].
    pub(crate) fn hops_of(&self, way: &Way) -> Option<Arc<[Weighted]>> {
        let (Way::Several(all), Some(kernel)) = (way, &self.kernel) else {
            return None;
        };
        let hop = |(way, weight): &(Way, u16)| {
            let Via::Unicast {
                gateway,
                oif,
                labels,
                onlink,
            } = kernel.via(way, &self.names)?
            else {
                return None;
            };
            let mut hop = self.learned_hop(gateway, oif);
            hop.onlink = onlink;
            if !labels.is_empty() {
                hop.encap = Encap::Mpls(labels);
            }
            Some(Weighted {
                hop,
                weight: *weight,
            })
        };
        let mut hops: Vec<Weighted> = all.iter().filter_map(hop).collect();
        // NOTE(interop): the greatest weight first, as BIRD has them.
        hops.sort_unstable_by_key(|w| (Reverse(w.weight), w.hop));
        hops.dedup_by_key(|w| w.hop);
        (hops.len() > 1).then(|| hops.into())
    }

    /// The hop of a route that another protocol has found: to `gateway`, if it is to none of
    /// our own networks, over the interface with this number.
    ///
    /// Time: O(1).
    pub(crate) fn learned_hop(&self, gateway: Option<IpAddr>, interface: u32) -> Hop {
        let name = self.names.get(&interface).map_or("", |n| n.as_str());
        let gateway = match gateway {
            Some(IpAddr::V6(a)) if a.is_unicast_link_local() => scope::scoped(a, name),
            Some(a) => return Hop::to(a, interface),
            None => scope::scoped(LINK, name),
        };
        Hop::to(IpAddr::V6(gateway.unwrap_or(LINK)), interface)
    }

    /// Whether `to` is on a network that we are on, or on the link of an interface. Every one
    /// is without a kernel table. What policy has dropped here goes to no next hop at all, so
    /// that nothing is asked of one (RFC 7999 §3.3).
    ///
    /// Time: O(1), and as [`Kernel::is_near`].
    pub(crate) fn is_near(&self, to: Target) -> bool {
        let kernel = self.kernel.as_ref();
        scope::is_scoped(to.addr)
            || Hop::drops(to.addr).is_some()
            || kernel.is_none_or(|k| k.is_near(to.reached_at()))
    }

    /// [`Kernel::link_local`]; none without a kernel table.
    ///
    /// Time: O(l), l the link-local addresses.
    pub(crate) fn link_local(&self, ours: IpAddr, peer: IpAddr) -> Option<Ipv6Addr> {
        self.kernel.as_ref()?.link_local(ours, peer)
    }

    /// The networks that the interfaces have addresses in, each with the name of its interface.
    ///
    /// Time: O(n), n of them.
    pub(crate) fn networks(&self) -> impl Iterator<Item = (OnLink, &str)> {
        let all = self.kernel.iter().flat_map(|k| &k.networks);
        all.filter_map(|n| Some((*n, self.names.get(&n.index)?.as_str())))
    }

    /// Those of `prefix`.
    ///
    /// Time: O(log n), n of them.
    pub(crate) fn networks_of(&self, prefix: Prefix) -> impl Iterator<Item = (OnLink, &str)> {
        let all = self.kernel.as_ref().map_or(&[][..], |k| &k.networks);
        let from = all.partition_point(|n| n.prefix < prefix);
        let its = all[from..].iter().take_while(move |n| n.prefix == prefix);
        its.filter_map(|n| Some((*n, self.names.get(&n.index)?.as_str())))
    }

    /// The address of the other kind on the interface that has the one we are known to `peer`
    /// by; what it has now without a kernel table.
    ///
    /// Time: O(1).
    pub(crate) fn other_addr(&self, peer: &PeerInfo) -> Option<IpAddr> {
        let kernel = self.kernel.as_ref();
        kernel.map_or(peer.options.other_addr, |k| k.other_addr(peer.local_addr))
    }

    /// `fe80::` on the interface with this number.
    ///
    /// Time: O(1).
    pub(crate) fn link_scope(&self, interface: u32) -> Option<Ipv6Addr> {
        scope::scoped(LINK, self.names.get(&interface)?)
    }

    /// [`Kernel::interface`]; none without a kernel table.
    ///
    /// Time: O(1).
    pub(crate) fn interface(&self, peer: IpAddr) -> Option<u32> {
        self.kernel.as_ref()?.interface(peer)
    }

    /// Whether next hops may resolve through a default route from now on: those that resolve
    /// otherwise by that, as [`NextHops::update`] gives them.
    ///
    /// Time: O(h w log n), h the next hops in use.
    pub(crate) fn set_through_default(&mut self, on: bool) -> Vec<(Target, Shift)> {
        self.through_default = on;
        for kernel in self.kernel.iter_mut().chain(&mut self.core) {
            kernel.through_default = on;
        }
        if self.kernel.is_none() {
            return Vec::new();
        }
        let mut shifts = self.resolve_again(KernelTable::Own, None);
        shifts.extend(self.resolve_again(KernelTable::Core, None));
        shifts
    }

    /// Take the costs from `source` from now on: the next hops whose cost
    /// that changes, as [`NextHops::update`] gives them.
    ///
    /// Time: O(h w log n), h the next hops in use.
    pub(crate) fn set_igp_cost(&mut self, source: IgpCost) -> Vec<(Target, Shift)> {
        self.igp_cost = source;
        for kernel in self.kernel.iter_mut().chain(&mut self.core) {
            kernel.igp_cost = source;
        }
        if self.kernel.is_none() {
            return Vec::new();
        }
        let mut shifts = self.resolve_again(KernelTable::Own, None);
        shifts.extend(self.resolve_again(KernelTable::Core, None));
        shifts
    }

    /// Whether next hops have costs.
    ///
    /// Time: O(1).
    pub(crate) fn has_costs(&self) -> bool {
        self.igp_cost != IgpCost::Off
    }

    /// The interior cost of the route with `attrs`, as route selection has it.
    ///
    /// Time: O(1).
    pub(crate) fn cost_of(&self, attrs: &AttrSet) -> u32 {
        // Asked of every candidate: without costs nothing is looked up for it.
        if !attrs.forward().is_loose() {
            return if self.has_costs() {
                self.cost(attrs.target())
            } else {
                0
            };
        }
        let to = attrs.target();
        match self.tracked(to) {
            Some(t) => t.resolution.loose_cost(),
            None => self.resolve(to).loose_cost(),
        }
    }

    /// The interior cost to `addr`.
    ///
    /// Time: O(1).
    pub(crate) fn cost(&self, to: Target) -> u32 {
        if self.igp_cost == IgpCost::Off {
            return 0;
        }
        match self.tracked(to) {
            Some(t) => t.resolution.cost(),
            None => self.resolve(to).cost(),
        }
    }

    /// Resolve the next hops in use again that are found in `table`, those `touched` covers or
    /// all of them: see [`NextHops::update`].
    fn resolve_again(
        &mut self,
        table: KernelTable,
        touched: Option<&[Prefix]>,
    ) -> Vec<(Target, Shift)> {
        let mut shifts = Vec::new();
        let touched = touched.map(Covering::new);
        for s in 0..self.slots.len() {
            let Some(t) = &self.slots[s] else {
                continue;
            };
            let to = t.to;
            let found_in = match (&self.core, to.encap) {
                (None, _) | (_, Encap::None) => KernelTable::Own,
                (Some(_), _) => KernelTable::Core,
            };
            if found_in != table {
                continue;
            }
            let addr = to.reached_at();
            // A changed prefix that covers the next hop, or an address that is
            // it, may change what it
            // resolves to; no other can.
            if !touched.as_ref().is_none_or(|t| t.covers(addr)) {
                continue;
            }
            let new = self.resolve(to);
            let is_near = self.is_near(to);
            // invariant: `s` is occupied, checked above.
            let t = self.slots[s].as_mut().unwrap();
            let old = std::mem::replace(&mut t.resolution, new);
            let was_near = std::mem::replace(&mut t.is_near, is_near);
            let shift = match (old.hop(), new.hop()) {
                (None, Some(_)) => Shift::Resolved,
                (Some(_), None) => Shift::Unresolved,
                (Some(a), Some(b)) if a != b || was_near != is_near => Shift::Moved,
                (Some(_), Some(_)) if old.cost() != new.cost() => Shift::Recosted,
                (Some(_), Some(_)) if old.through_len() != new.through_len() => {
                    shifts.push((to, Shift::Rerouted));
                    continue;
                }
                _ => continue,
            };
            if let Some(label) = t.label {
                self.labels.changes.push((label, new.hop()));
            }
            t.before = Some(old);
            // invariant: fewer than 2^32 next hops.
            self.changed(u32::try_from(s).unwrap());
            shifts.push((to, shift));
        }
        shifts.sort_unstable_by_key(|(a, _)| *a);
        shifts
    }

    /// Those of `shifts`' next hops that have no list of their destinations, if any, for a look
    /// at every route with [`NextHops::seek`]. There are `all` IPv4 destinations, and others.
    ///
    /// Time: O(h), h the next hops.
    pub(crate) fn unlisted(
        &self,
        shifts: &[(Target, Shift)],
        all: (usize, usize),
    ) -> Option<Sought> {
        let moved = shifts.iter().filter(|(_, how)| *how != Shift::Rerouted);
        let mut found: Option<Sought> = None;
        for s in moved.filter_map(|(to, _)| self.find(*to)) {
            let Some(t) = &self.slots[at(s)] else {
                continue;
            };
            if t.v4.list.is_some() && t.v6.list.is_some() {
                continue;
            }
            let sought = found.get_or_insert_with(|| Sought {
                slots: vec![false; self.slots.len()],
                lists: HashMap::new(),
            });
            sought.slots[at(s)] = true;
            if t.v4.wants_list(all.0) || t.v6.wants_list(all.1) {
                sought.lists.insert(s, Default::default());
            }
        }
        found
    }

    /// Whether `dest`, the destination of `prefix`, has a route through one of `sought`, which
    /// notes it if so.
    ///
    /// Time: O(k), k the routes to the destination.
    pub(crate) fn seek(&self, sought: &mut Sought, prefix: Prefix, dest: Dest<'_>) -> bool {
        let mut has = false;
        for (r, _) in dest.iter() {
            let known = self.pool.hop(r).0;
            let Some(s) = known.or_else(|| self.find(self.pool.next_hop(r))) else {
                continue;
            };
            if !sought.slots[at(s)] {
                continue;
            }
            has = true;
            if let Some((v4, v6)) = sought.lists.get_mut(&s) {
                match Ipv4Key::new(prefix) {
                    Some(k) => v4.push(k),
                    None => v6.push(prefix),
                }
            }
        }
        has
    }

    /// Have the lists again that `sought` has found.
    ///
    /// Time: O(m log m), m the destinations in them.
    pub(crate) fn relist(&mut self, sought: Sought, all: (usize, usize)) {
        for (s, (mut v4, mut v6)) in sought.lists {
            v4.sort_unstable();
            v4.dedup();
            v6.sort_unstable();
            v6.dedup();
            let t = self.get_mut(s);
            if t.v4.wants_list(all.0) {
                t.v4.relist(&v4);
            }
            if t.v6.wants_list(all.1) {
                t.v6.relist(&v6);
            }
        }
    }

    /// The destinations with a route through any of `shifts`' next hops, and those of `more`,
    /// in prefix order, each once; for one that is [`Shift::Rerouted`] those that cover it,
    /// whether there is a route or not. Without those of next hops that have no list.
    ///
    /// Time: O(m), m the destinations through these next hops, and O(m log
    /// m) for several of them.
    pub(crate) fn destinations(
        &mut self,
        shifts: &[(Target, Shift)],
        more: (Vec<Ipv4Key>, Vec<Prefix>),
    ) -> (Vec<Ipv4Key>, Vec<Prefix>) {
        let (mut v4, mut v6) = more;
        let mut sets = if v4.is_empty() && v6.is_empty() { 0 } else { 2 };
        for (to, how) in shifts {
            if *how == Shift::Rerouted {
                let addr = to.addr.to_canonical();
                let most = Prefix::host(addr).prefix_len();
                for p in (0..=most).filter_map(|len| Prefix::new(addr, len)) {
                    match Ipv4Key::new(p) {
                        Some(k) => v4.push(k),
                        None => v6.push(p),
                    }
                }
                sets += 2;
                continue;
            }
            let Some(s) = self.find(*to) else {
                continue;
            };
            let t = self.get_mut(s);
            v4.extend(t.v4.list.iter_mut().flat_map(Members::members));
            v6.extend(t.v6.list.iter_mut().flat_map(Members::members));
            sets += 1;
        }
        // One next hop's set is in order already; several are merged.
        if sets > 1 {
            v4.sort_unstable();
            v4.dedup();
            v6.sort_unstable();
            v6.dedup();
        }
        (v4, v6)
    }

    /// The report of next hop `addr`.
    ///
    /// Time: O(1), and O(n), n our networks, for an address of ours.
    pub(crate) fn report(&self, to: Target) -> NextHopReport {
        let (resolution, routes) = match self.tracked(to) {
            Some(t) => (
                t.resolution,
                usize::try_from(t.routes).unwrap_or(usize::MAX),
            ),
            None => (self.resolve(to), 0),
        };
        let interface = resolution
            .hop()
            .and_then(|h| h.oif)
            .and_then(|oif| self.names.get(&oif).cloned());
        // The one that has our address.
        let ours = || {
            let mut all = self.networks();
            all.find_map(|(n, name)| (n.addr == to.addr).then(|| name.to_owned()))
        };
        let is_ours = resolution == Resolution::Ours;
        let interface = interface.or_else(|| is_ours.then(ours).flatten());
        NextHopReport {
            to,
            resolution,
            interface,
            routes,
            label: self.label(to),
        }
    }

    /// Every next hop in use, in address order.
    ///
    /// Time: O(h log h), h the next hops in use.
    pub(crate) fn reports(&self) -> Vec<NextHopReport> {
        let mut all: Vec<Target> = self.index.keys().copied().collect();
        all.retain(|to| to.addr != KERNELS);
        all.sort_unstable();
        all.into_iter().map(|to| self.report(to)).collect()
    }

    /// Every prefix the kernel has a route to.
    ///
    /// Time: O(1), and each prefix O(1).
    pub(crate) fn kernel_prefixes(&self) -> impl Iterator<Item = Prefix> {
        (self.kernel.iter()).flat_map(|k| k.v4.routes.keys().chain(k.v6.routes.keys()).copied())
    }

    /// The route the kernel uses to `prefix` itself.
    ///
    /// Time: O(log n).
    pub(crate) fn kernel_route(&self, prefix: Prefix) -> Option<&KernelRoute> {
        self.kernel.as_ref()?.route(prefix)
    }

    /// The copy of the kernel's routes.
    ///
    /// Time: O(n), n of them, for tests.
    #[cfg(test)]
    pub(crate) fn kernel_table(&self) -> Vec<KernelRoute> {
        let all = self.kernel.iter().flat_map(|k| [&k.v4, &k.v6]);
        all.flat_map(|f| f.routes.values().flatten().copied())
            .collect()
    }

    /// Whether the kernel has a route to `prefix` or to a prefix that covers
    /// it. A default route covers no other than itself here.
    ///
    /// Time: O(w log n), as [`Kernel::lookup`].
    pub(crate) fn kernel_covers(&self, prefix: Prefix) -> bool {
        (prefix.prefix_len().min(1)..=prefix.prefix_len()).any(|len| {
            let covering = Prefix::new(prefix.addr(), len);
            covering.is_some_and(|p| self.kernel_route(p).is_some())
        })
    }

    /// Routes in the copy of the kernel's table; `None` without one.
    ///
    /// Time: O(n), n the kernel's routes.
    pub(crate) fn kernel_routes(&self) -> Option<usize> {
        self.kernel.as_ref().map(Kernel::len)
    }

    /// Check that what `packed` says of its next hop is so.
    ///
    /// Time: O(1).
    #[cfg(test)]
    pub(crate) fn check_hop(&self, packed: &Packed) {
        if let (Some(hop), _) = self.pool.hop(packed) {
            assert_eq!(self.find(self.pool.next_hop(packed)), Some(hop));
        }
    }

    /// The next hops tracked, with their route counts and destinations,
    /// for `Rib::check_next_hops`; and that each resolution is what the
    /// copy gives now, and nothing is left of an input.
    ///
    /// Time: O(n), for tests.
    #[cfg(test)]
    pub(crate) fn check(&self, want: &HashMap<Target, Uses>) {
        use std::collections::BTreeSet;
        assert!(self.changed.is_empty(), "changed: {:?}", self.changed);
        assert!(self.zeroed.is_empty(), "zeroed: {:?}", self.zeroed);
        let mut have = HashMap::new();
        for t in self.slots.iter().flatten() {
            assert_eq!(
                self.index
                    .get(&t.to)
                    .map(|&s| self.slots[at(s)].as_ref().map(|t| t.to)),
                Some(Some(t.to))
            );
            assert_eq!(t.resolution, self.resolve(t.to), "{}", t.to);
            let uses = want.get(&t.to).expect("it is in use");
            let of = |n: usize, there: usize| assert!(n >= there, "{n} of {there}, {}", t.to);
            of(t.v4.count, uses.1.len());
            of(t.v6.count, uses.2.len());
            let v4: BTreeSet<Ipv4Key> = (t.v4.list.as_ref())
                .map_or_else(|| uses.1.clone(), |l| l.snapshot().into_iter().collect());
            let v6: BTreeSet<Prefix> = (t.v6.list.as_ref())
                .map_or_else(|| uses.2.clone(), |l| l.snapshot().into_iter().collect());
            have.insert(t.to, (t.routes, v4, v6));
        }
        assert_eq!(self.index.len(), have.len());
        assert_eq!(&have, want);
    }

    /// Whether there are lists of the destinations through `to`.
    ///
    /// Time: O(1).
    #[cfg(test)]
    pub(crate) fn is_listed(&self, to: Target) -> bool {
        self.tracked(to)
            .is_some_and(|t| t.v4.list.is_some() && t.v6.list.is_some())
    }

    /// What `addr` resolves to, for the tests' checks.
    ///
    /// Time: O(1), or as [`Kernel::lookup`] for a next hop not in use.
    #[cfg(test)]
    pub(crate) fn resolution(&self, to: Target) -> Resolution {
        self.tracked(to)
            .map_or_else(|| self.resolve(to), |t| t.resolution)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// Whatever members come and go, and whenever the logs are folded
        /// in, the set is the one a B-tree set would hold.
        #[test]
        fn members_are_the_set_a_btree_holds(
            ops in proptest::collection::vec((0u32..24, 0u8..8), 0..300),
        ) {
            let mut m: Members<u32> = Members::default();
            let mut model = BTreeSet::new();
            for (k, op) in ops {
                match op {
                    // Folded in now and then, as an input ends or a next
                    // hop's resolution changes.
                    0 => {
                        prop_assert!(m.members().eq(model.iter().copied()));
                    }
                    1 if m.untidy() => m.compact(),
                    // Added when not a member, removed when one: what the
                    // destination's routes tell the callers.
                    _ if model.insert(k) => m.insert(k),
                    _ => {
                        model.remove(&k);
                        m.remove(k);
                    }
                }
                prop_assert_eq!(m.snapshot(), model.iter().copied().collect::<Vec<_>>());
            }
        }
    }

    /// A prefix's list of the kernel's routes takes the room of those it
    /// has, however they came and went.
    #[test]
    fn a_list_of_kernel_routes_has_room_for_its_routes_alone() {
        /// How many routes each prefix has, having checked that its list has
        /// room for no more.
        fn held(kernel: &Kernel) -> Vec<usize> {
            let lists = [&kernel.v4, &kernel.v6].into_iter();
            lists
                .flat_map(|f| f.routes.values())
                .map(|routes| {
                    assert_eq!(routes.capacity(), routes.len());
                    routes.len()
                })
                .collect()
        }
        let to = |prefix: &str, metric| KernelRoute {
            prefix: prefix.parse().unwrap(),
            metric,
            via: Via::Unreachable,
            protocol: 4,
            is_shared: false,
        };
        let mut kernel = Kernel::default();
        for prefix in ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/48"] {
            kernel.insert(to(prefix, 20));
        }
        assert_eq!(held(&kernel), [1, 1, 1]);
        // After the route there, before it, and in its place.
        kernel.insert(to("192.0.2.0/24", 30));
        assert_eq!(held(&kernel), [2, 1, 1]);
        kernel.insert(to("192.0.2.0/24", 10));
        kernel.insert(to("192.0.2.0/24", 20));
        assert_eq!(held(&kernel), [3, 1, 1]);
        let prefix = to("192.0.2.0/24", 0).prefix;
        kernel.remove(prefix, 20);
        assert_eq!(held(&kernel), [2, 1, 1]);
        kernel.remove(prefix, 30);
        assert_eq!(held(&kernel), [1, 1, 1]);
        kernel.remove(prefix, 10);
        assert_eq!(held(&kernel), [1, 1]);
    }

    #[test]
    fn logs_are_folded_in_once_they_are_a_quarter_of_the_set() {
        let mut m: Members<u32> = Members::default();
        for k in 0..64 {
            m.insert(k);
        }
        assert!(!m.untidy());
        m.insert(64);
        assert!(m.untidy());
        m.compact();
        assert_eq!(m.base.len(), 65);
        assert!(m.added.is_empty() && m.removed.is_empty());
        // Removals count too: 81 changes of a set of 65 are untidy.
        for k in 0..65 {
            m.remove(k);
        }
        assert!(!m.untidy());
        for k in 100..116 {
            m.insert(k);
        }
        assert!(m.untidy());
        assert!(m.members().eq(100..116));
    }
}
