//! `show route` and `show static`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use bgpfc_birdc::attribute;
use bgpfc_birdc::command::{Channel, Destination, Exports, Protocols, ShowRoute, Stats, Tables};
use bgpfc_birdc::reply::code;
use bgpfc_config::ast as config;
use bgpfc_config::bird::{AnyIgp, IgpKind, object};
use bgpfc_fib::Hop as FibHop;
use bgpfc_filter::value::{PathText, extended_text};
use bgpfc_filter::{Attribute, Net, Symbol, Symbols, Value};
use bgpfc_fsm::State;
use bgpfc_policy::bird::{self, Shows};
use bgpfc_rib::multipath::Weighted;
use bgpfc_rib::nexthop::{Hop, Resolution, Target, UNKNOWN_COST, Via};
use bgpfc_rib::{AttrSet, Extra, Forward, LocalSource, OriginSaid};
use bgpfc_rpki::{Vrp, VrpSet};
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::community::Community;
use bgpfc_wire::encap::Encap;
use bgpfc_wire::evpn::{Route as Evpn, Segment};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::vpn::Label;

use super::coordinator::View;
use super::labels;
use super::pipes;
use super::protocols::Other;
use super::tables::{self, Holds, Listed, NO_TABLES, roa};
use super::{Done, Failed, Out, Session, nothing};
use crate::bfd::OtherReport;
use crate::control;
use crate::messages::{NextHopsReport, PAGE, RouteReport, Which};
use crate::peer::Brief;
use crate::text;

/// The preference of a route: what policy gave it, or what BIRD has for one from there.
fn preference(r: &RouteReport) -> u32 {
    let given = r.attrs.extra().and_then(|e| e.preference);
    given.unwrap_or(match LocalSource::of(r.peer) {
        None => 100,
        Some(LocalSource::Redistributed) => 10,
        // Policy gives them one each.
        Some(LocalSource::Learned) => 150,
        // RFC 4364 §4.3.1: what of the VPNs is not our own is told by the family.
        Some(LocalSource::Crossed) if r.name.is_none() => 80,
        Some(LocalSource::Crossed) => 120,
        Some(LocalSource::Labeled) => 0,
        Some(_) => 200,
    })
}

/// What the comparison of its routes among those of one neighboring AS takes from a neighbor.
struct Grouped {
    internal: bool,
    local_as: Asn,
    /// `path metric off` and `igp metric off`.
    any_length: bool,
    any_cost: bool,
}

fn grouped(c: &config::Config) -> HashMap<IpAddr, Grouped> {
    let its = |n: &&config::Neighbor| n.also.contains(&config::Also::DeterministicMed);
    let of = |n: &config::Neighbor| {
        let local_as = n.local_as.map_or(c.local_as, |l| l.asn);
        let g = Grouped {
            internal: n.remote_as == local_as,
            local_as,
            any_length: n.also.contains(&config::Also::AnyLength),
            any_cost: n.also.contains(&config::Also::AnyCost)
                || n.next_hop_check == config::NextHopCheck::On && n.fixed_cost().is_none(),
        };
        (n.addr, g)
    };
    let is_birds = |_: &&config::Neighbor| c.bird.is_some();
    let all = c.neighbors.iter().filter(is_birds);
    all.filter(its).map(of).collect()
}

/// What the file says of the way to the next hops of each neighbor.
fn costs(c: &config::Config) -> HashMap<IpAddr, u32> {
    let one = |n: &config::Neighbor| Some((n.addr, n.fixed_cost()?));
    c.neighbors.iter().filter_map(one).collect()
}

/// Where packets for a next hop go.
struct Way {
    gateway: Option<IpAddr>,
    interface: Option<String>,
    cost: u32,
    onlink: bool,
    encap: Encap,
}

/// Who routes go to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum To {
    Neighbor(IpAddr),
    /// The kernel's table of this family.
    Kernel(AddressFamily),
    /// The neighbors of this protocol of `bgpfc-igpd`.
    Igp(ToIgp),
    /// The other table of this `pipe`, by its place among the protocols.
    Pipe(usize),
}

/// A protocol of `bgpfc-igpd` that routes go to.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ToIgp {
    /// Its place among those, and among all protocols.
    at: usize,
    source: u16,
    /// Its family, if it has one alone.
    family: Option<AddressFamily>,
    /// Whether its filter is asked about its own routes, too.
    tells_own: bool,
}

/// The attribute that has the number `n` among those that `symbols` declare, and its name.
fn attribute(symbols: &Symbols, n: u16) -> Option<(String, Attribute)> {
    symbols.iter().find_map(|(name, s)| match s {
        Symbol::Attribute(a @ Attribute::Own(number, _)) if *number == n => {
            Some((name.to_owned(), *a))
        }
        _ => None,
    })
}

/// The names of interfaces, each asked for once.
#[derive(Default)]
struct Links(RefCell<HashMap<u32, Option<Arc<str>>>>);

impl Links {
    fn get(&self, index: u32) -> Option<Arc<str>> {
        let mut known = self.0.borrow_mut();
        let name = known
            .entry(index)
            .or_insert_with(|| bgpfc_sys::interface_name(index).ok().map(Into::into));
        name.clone()
    }
}

/// How some things of a route are told.
struct Told<'a> {
    /// The name and the kind of an attribute that the file declares, by its number.
    declared: &'a dyn Fn(u16) -> Option<(String, Attribute)>,
    /// The time that something happened at.
    changed: &'a dyn Fn(Instant) -> String,
}

/// What the lines of routes need beside the routes.
struct Shown<'a> {
    asked: &'a ShowRoute,
    names: HashMap<IpAddr, Arc<str>>,
    /// The other way round.
    neighbors: HashMap<Arc<str>, IpAddr>,
    /// Those of all protocols of a file in BIRD's language, in its order.
    own: Vec<Arc<str>>,
    /// Of which kind each of them is.
    kinds: Vec<&'static str>,
    /// What the operator calls the attributes of the configuration, by their numbers.
    named: &'a dyn Fn(u16) -> Option<(String, Attribute)>,
    /// The names of the interfaces.
    links: Links,
    /// The time of a route that changed then, where it is kept (`route-times`).
    changed: &'a dyn Fn(Instant) -> String,
    /// Since when each neighbor's session is up, for the routes of which it is not.
    since: HashMap<IpAddr, String>,
    /// Since when bgpfcd runs, and with it our own routes.
    started: String,
    /// The BGP Identifiers of the neighbors.
    ids: HashMap<IpAddr, RouterId>,
    /// The neighbors with `deterministic med on`.
    grouped: HashMap<IpAddr, Grouped>,
    /// `cost` of the neighbors that have one.
    costs: HashMap<IpAddr, u32>,
    ways: HashMap<Target, Way>,
    recursive: Recursive,
    /// Whether routes to labels go to the kernel.
    leads_labels: bool,
    /// What a filter may validate with.
    records: bird::Records,
    /// The names of the tables for IPv4 and for IPv6.
    table_of: [String; 2],
}

/// Where `r` leads, as filters have it.
fn net_of(r: &RouteReport) -> Net {
    let named = r.name.as_ref();
    let named = named.and_then(|(family, key)| bird::labels::net(*family, key));
    named.unwrap_or(Net::Ip(r.prefix))
}

/// The static routes of `config`, each with where it leads.
fn statics_of(config: &bgpfc_config::Config) -> impl Iterator<Item = (Net, &config::Network)> {
    let networks = config.originate.iter().flat_map(|o| &o.networks);
    let others = config.bird.iter().flat_map(|b| &b.objects);
    let others = others.filter_map(|(f, key, n)| Some((bird::labels::net(*f, key)?, n)));
    networks.map(|n| (Net::Ip(n.prefix), n)).chain(others)
}

/// What of `config` is for the table `name`. The planes there are may be in another order than
/// those of the file, which has changed since they began.
fn config_of<'a>(config: &'a config::Config, name: &str) -> &'a config::Config {
    let planes = config.bird.iter().flat_map(|b| &b.planes);
    let mut its = planes.filter(|(table, _)| **table == *name);
    its.next().map_or(config, |(_, c)| c)
}

/// The routes to a table of a file in BIRD's language whose next hops are looked for in a table.
#[derive(Default)]
struct Recursive {
    /// Whether the file is one, where the others have no metric.
    known: bool,
    /// The neighbors whose are, each with whether its channel has this very table: what comes
    /// through a `pipe` says no more where its next hop was found.
    neighbors: HashMap<IpAddr, bool>,
    /// The static ones, by the protocol, likewise.
    statics: HashMap<(Net, Option<u16>), bool>,
    /// Their next hops, by the protocol, which the routes to their labels have as well.
    of_labels: HashSet<(IpAddr, Option<u16>)>,
}

impl Recursive {
    /// Those to the table `name`, of which `config` is.
    fn of(config: &bgpfc_config::Config, name: &str) -> Recursive {
        let Some(own) = config.bird.as_deref() else {
            return Recursive::default();
        };
        let far = |n: &&config::Neighbor| n.next_hop_check == config::NextHopCheck::Off;
        let is_its = |n: &config::Neighbor| n.name.as_ref().is_some_and(|n| own.has_table(n, name));
        let neighbors = config.neighbor_blocks().filter(far);
        let (mut statics, mut of_labels) = (HashMap::new(), HashSet::new());
        for (net, n) in statics_of(config) {
            let way = n.way.as_ref().map(config::Way::plain);
            if let Some(config::Way::Recursive(to)) = way {
                of_labels.insert((*to, n.source));
                let of = n.source.and_then(|s| own.protocols.get(usize::from(s)));
                let is_its = of.is_some_and(|p| own.has_table(&p.name, name));
                statics.insert((net, n.source), is_its);
            }
        }
        Recursive {
            known: true,
            neighbors: neighbors.map(|n| (n.addr, is_its(n))).collect(),
            statics,
            of_labels,
        }
    }

    /// Whether `r` is one of them, and has its first table here.
    fn has(&self, r: &RouteReport) -> Option<bool> {
        if LocalSource::of(r.peer) == Some(LocalSource::Originated) {
            let source = r.attrs.extra().and_then(|e| e.source);
            return self.statics.get(&(net_of(r), source)).copied();
        }
        if LocalSource::of(r.peer) == Some(LocalSource::Labeled) {
            let source = r.attrs.extra().and_then(|e| e.source);
            let has = self.of_labels.contains(&(r.attrs.next_hop_addr(), source));
            return has.then_some(true);
        }
        self.neighbors.get(&r.peer).copied()
    }

    /// The same of one to a label that was given to a route of the neighbor `of`.
    fn has_label_of(&self, of: IpAddr) -> Option<bool> {
        self.neighbors.get(&of).copied()
    }
}

/// Where packets for each next hop go.
fn ways_of(all: NextHopsReport) -> HashMap<Target, Way> {
    let ways = all.next_hops.into_iter().map(|n| {
        let (hop, cost) = match n.resolution {
            Resolution::Resolved { hop, cost, .. } => (Some(hop), cost),
            _ => (None, 0),
        };
        // Of an Ethernet VPN this router may be the one that it is to.
        let ours = (n.resolution == Resolution::Ours).then_some(n.to.addr);
        let way = Way {
            gateway: hop.map(|h| h.gateway).or(ours),
            interface: n.interface,
            cost,
            onlink: hop.is_some_and(|h| h.onlink),
            encap: hop.map_or(Encap::None, |h| h.encap),
        };
        (n.to, way)
    });
    ways.collect()
}

/// How many there were.
#[derive(Clone, Copy, Default)]
pub(super) struct Counts {
    pub(super) shown: usize,
    pub(super) routes: usize,
    pub(super) networks: usize,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.shown += other.shown;
        self.routes += other.routes;
        self.networks += other.networks;
    }
}

fn origin(o: Origin) -> (&'static str, char) {
    match o {
        Origin::Igp => ("IGP", 'i'),
        Origin::Egp => ("EGP", 'e'),
        Origin::Incomplete => ("Incomplete", '?'),
    }
}

/// Routes that are compared with each other first: of one preference and neighboring AS.
type Group = (u32, Asn);
/// What they are compared by, the least being the best.
type Rank = (bool, std::cmp::Reverse<u32>, u16, Origin, u32, bool, u32);

impl Shown<'_> {
    /// What the protocol that a route is from is called.
    fn name(&self, peer: IpAddr, extra: Option<&Extra>) -> Arc<str> {
        let own = extra.and_then(|e| self.own.get(usize::from(e.source?)));
        if let Some(name) = own.or_else(|| self.names.get(&peer)) {
            return Arc::clone(name);
        }
        match LocalSource::of(peer) {
            Some(LocalSource::Originated) => "static1".into(),
            Some(LocalSource::Redistributed) => "kernel1".into(),
            Some(LocalSource::Aggregated) => "aggregate1".into(),
            Some(LocalSource::Learned) => "igp1".into(),
            Some(LocalSource::Crossed | LocalSource::Labeled) => "l3vpn1".into(),
            // Gone from the configuration, and its routes about to go.
            None => peer.to_string().into(),
        }
    }

    /// Of which kind the protocol is that `r`, a route of our own, is from.
    fn kind(&self, r: &RouteReport) -> Option<&'static str> {
        let source = r.attrs.extra()?.source?;
        self.kinds.get(usize::from(source)).copied()
    }

    /// The neighbor that `r` is from, or the one whose routes have the label that it is to.
    ///
    /// Time: O(1).
    fn neighbor_of(&self, r: &RouteReport) -> Option<IpAddr> {
        match LocalSource::of(r.peer) {
            None => Some(r.peer),
            Some(LocalSource::Labeled) if self.kind(r) == Some("BGP") => {
                let name = self.own.get(usize::from(r.attrs.extra()?.source?))?;
                self.neighbors.get(name).copied()
            }
            Some(_) => None,
        }
    }

    /// Whether the next hop of `r` was looked for in a table, and whether in one that is shown.
    fn recursive(&self, r: &RouteReport) -> Option<bool> {
        match (LocalSource::of(r.peer), self.neighbor_of(r)) {
            (Some(_), Some(of)) => self.recursive.has_label_of(of),
            _ => self.recursive.has(r),
        }
    }

    /// The lines on where `r` goes that are after its first one.
    fn write_ways(&self, r: &RouteReport, line: &mut String, out: &mut dyn Out) -> io::Result<()> {
        line.clear();
        let hops = r.attrs.extra().and_then(|e| e.hops.as_deref());
        match (r.kernel, hops) {
            (Some(via), _) => self.write_kernel_hop(line, via),
            (None, Some(hops)) => return self.write_hops(hops, out),
            (None, None) => write_hop(line, self.ways.get(&r.used.target()), &r.used),
        }
        out.line(code::ROUTE, line)
    }

    /// What is said of a route of ours to a label or through `l3vpn` after its preference: the
    /// metric that it came with or, of one that BGP is told of, that of its next hop.
    fn write_metric(&self, r: &RouteReport, line: &mut String) {
        if let Some(LocalSource::Labeled) = LocalSource::of(r.peer)
            && self.kind(r) != Some("L3VPN")
        {
            let way = self.ways.get(&r.used.target());
            let cost = way.map_or(0, |w| w.cost);
            // It is said of those of BGP alone.
            if cost > 0 && self.neighbor_of(r).is_some() && self.recursive(r).is_some() {
                line.push('/');
                line.push_str(&metric(cost, "?"));
            }
        } else {
            let cost = r.attrs.extra().and_then(|e| e.cost);
            line.push('/');
            line.push_str(&metric(cost.unwrap_or(UNKNOWN_COST), "?"));
        }
        line.push(')');
        // There is no path, whose last AS would be here.
        if self.neighbor_of(r).is_some() {
            line.push_str(" []");
        }
    }

    /// Whether it is one of those that were asked for, and what the filter made of it.
    fn wants(&self, r: &RouteReport) -> Shows {
        let is_from = |p: &String| *self.name(r.peer, r.attrs.extra()) == **p;
        if !self.asked.protocol.as_ref().is_none_or(is_from) {
            return Shows::No;
        }
        let Some(filter) = &self.asked.filter else {
            return Shows::AsItIs;
        };
        let way = self.ways.get(&r.attrs.target());
        let route = bgpfc_policy::Route {
            prefix: r.prefix,
            family: (r.name.as_ref()).map_or(r.prefix.family(), |(family, _)| *family),
            attrs: &r.attrs,
            neighbor: r.peer,
            // Nothing in a filter of a command asks for these.
            kind: bgpfc_wire::update::PeerKind::External,
            remote_as: Asn(0),
            local_as: Asn(0),
            local_addr: r.peer,
            extended_next_hop: false,
            rov: r.rov_set.unwrap_or(r.rov),
            egress: None,
        };
        // One of the kernel's own, or the first of several.
        let hops = r.attrs.extra().and_then(|e| e.hops.as_deref());
        let hop = match (r.kernel, hops.and_then(<[_]>::first)) {
            (Some(Via::Unicast { gateway, oif, .. }), _) => Some((gateway, Some(oif))),
            (_, Some(w)) => Some(((!w.hop.is_link()).then_some(w.hop.gateway), w.hop.oif)),
            _ => None,
        };
        let interface = hop.and_then(|h| h.1).and_then(|oif| self.links.get(oif));
        let more = bird::More {
            gateway: hop.map_or_else(|| way.and_then(|w| w.gateway), |h| h.0),
            interface: (interface.as_deref()).or_else(|| way.and_then(|w| w.interface.as_deref())),
            cost: way.map_or(0, |w| w.cost),
            records: &self.records,
            net: (r.name.as_ref()).and_then(|(family, key)| bird::labels::net(*family, key)),
            kind: self.kind(r),
        };
        bird::shows(filter, &route, &|from, extra| self.name(from, extra), &more)
    }

    /// What `r` is compared by with others from its neighboring AS and of its preference, and with
    /// which, if its neighbor has `deterministic med on`.
    fn rank(&self, r: &RouteReport) -> Option<(Group, Rank)> {
        let g = self.grouped.get(&r.peer)?;
        let a = &*r.attrs;
        let found = || self.ways.get(&r.used.target()).map_or(0, |w| w.cost);
        let cost = self.costs.get(&r.peer).copied().unwrap_or_else(found);
        let group = (preference(r), a.as_path().first_asn().unwrap_or(g.local_as));
        let rank = (
            a.communities().any(|c| c == Community::LLGR_STALE),
            std::cmp::Reverse(a.local_pref().unwrap_or(100)),
            if g.any_length { 0 } else { a.hop_count() },
            a.origin(),
            a.med().unwrap_or(0),
            g.internal,
            if g.any_cost { 0 } else { cost },
        );
        Some((group, rank))
    }

    /// The best of each group among `routes`, those to a network.
    ///
    /// Time: O(n), n the routes.
    fn best_of_groups(&self, routes: &[RouteReport]) -> HashMap<Group, Rank> {
        let mut best = HashMap::new();
        if self.grouped.is_empty() {
            return best;
        }
        let used = routes.iter().filter(|r| r.held.is_none());
        for (group, rank) in used.filter_map(|r| self.rank(r)) {
            let least = best.entry(group).or_insert(rank);
            *least = rank.min(*least);
        }
        best
    }

    /// Whether `r` is not among the `best` of those of one
    /// preference from its neighboring AS, which with `deterministic med on` are compared first.
    ///
    /// Time: O(1).
    fn sets_aside(&self, r: &RouteReport, best: &HashMap<Group, Rank>) -> bool {
        r.held.is_none()
            && (self.rank(r)).is_some_and(|(g, rank)| best.get(&g).is_some_and(|b| *b < rank))
    }

    /// The lines of a route, `first` being the first of its network that is shown, `set_aside` as
    /// [`sets_aside`](Self::sets_aside) has it. `line` is
    /// there to put them together in: a listing has millions.
    fn write(
        &self,
        r: &RouteReport,
        (first, set_aside): (bool, bool),
        line: &mut String,
        out: &mut dyn Out,
    ) -> io::Result<()> {
        let a = &*r.attrs;
        let own = LocalSource::of(r.peer);
        let used = &*r.used;
        let way = self.ways.get(&used.target());
        line.clear();
        if first {
            labels::destination(line, r);
        }
        text::left(line, 0, 20);
        let is_flow = matches!(net_of(r), Net::Flow(_));
        let found = way.and_then(|w| w.gateway).filter(|_| !is_flow);
        let is_lost = used.forward().is_loose() && found.is_none();
        let drops = drops(used).or(is_lost.then_some("unreachable"));
        line.push_str(match drops {
            Some("prohibit") => " prohibited [",
            Some("unreachable") => " unreachable [",
            Some(_) => " blackhole [",
            // Whether it is one of who has the traffic is not looked at.
            None if is_flow => " unknown [",
            None => " unicast [",
        });
        match self.names.get(&r.peer) {
            Some(name) => line.push_str(name),
            None => line.push_str(&self.name(r.peer, a.extra())),
        }
        line.push(' ');
        let of = self.neighbor_of(r).unwrap_or(r.peer);
        match r.changed {
            Some(at) => line.push_str(&(self.changed)(at)),
            None => line.push_str(self.since.get(&of).unwrap_or(&self.started)),
        }
        let from = match own {
            None => Some(r.peer),
            Some(_) => a.extra().and_then(|e| e.from.or_else(|| bird::told_by(e))),
        };
        if let Some(from) = from.filter(|f| found != Some(*f)) {
            line.push_str(" from ");
            text::address(line, from);
        }
        // The kernel has no way for labels that drops packets.
        let is_refused = self.leads_labels
            && drops.is_some()
            && r.name
                .as_ref()
                .is_some_and(|n| n.0 == AddressFamily::LABELS);
        line.push_str(match (r.best, is_refused) {
            (true, true) => "] !",
            (true, false) => "] *",
            (false, _) => "]",
        });
        let igp = own.and_then(|_| bird::igp_line(a.extra()?, preference(r)));
        if igp.is_none() {
            line.push_str(" (");
            text::number(line, preference(r));
        }
        if set_aside {
            line.push('-');
        }
        if let Some(igp) = &igp {
            line.push_str(igp);
        } else if let Some(LocalSource::Crossed | LocalSource::Labeled) = own {
            self.write_metric(r, line);
        } else if own.is_none() {
            // By the community alone, as it is where the route is stale for a longer time.
            if a.communities().any(|c| c == Community::LLGR_STALE) {
                line.push('s');
            }
            let is_found = !self.recursive.known || self.recursive.has(r).is_some();
            let found = way.map(|w| w.cost).filter(|c| *c > 0 && is_found);
            if let Some(cost) = self.costs.get(&r.peer).copied().or(found) {
                line.push('/');
                line.push_str(&metric(cost, "?"));
            }
            line.push_str(") [");
            if let Some(last) = a.as_path().outside_asns().last() {
                line.push_str("AS");
                text::number(line, last.0);
            }
            line.push(origin(a.origin()).1);
            line.push(']');
        } else {
            line.push(')');
        }
        out.line(code::ROUTE, line)?;
        if drops.is_none() && !is_flow {
            self.write_ways(r, line, out)?;
        }
        if self.asked.verbose {
            self.attributes(r, out)?;
        }
        Ok(())
    }

    /// The ways of a route that goes several at once, or one that it came with.
    fn write_hops(&self, hops: &[Weighted], out: &mut dyn Out) -> io::Result<()> {
        for h in hops {
            let on = h.hop.oif.and_then(|oif| self.links.get(oif));
            let on = on.as_deref().unwrap_or("---");
            let labels = labels::within(h.hop.encap);
            let mut text = if h.hop.is_link() {
                format!("\tdev {on}{labels}")
            } else {
                let gateway = scope::raw(h.hop.gateway);
                format!("\tvia {gateway} on {on}{labels}")
            };
            if h.hop.onlink {
                text.push_str(" onlink");
            }
            // NOTE(interop): BIRD says nothing of the weight of a link.
            if hops.len() > 1 && !h.hop.is_link() {
                let _ = write!(text, " weight {}", h.weight);
            }
            out.line(code::ROUTE, &text)?;
        }
        Ok(())
    }
}

impl Shown<'_> {
    /// Where the kernel's own route goes.
    fn write_kernel_hop(&self, line: &mut String, via: Via) {
        let Via::Unicast { gateway, oif, .. } = via else {
            line.push_str("\tdev ---");
            return;
        };
        let name = self.links.get(oif);
        let name = name.as_deref().unwrap_or("---");
        match gateway {
            Some(gateway) => {
                line.push_str("\tvia ");
                text::address(line, gateway);
                line.push_str(" on ");
            }
            None => line.push_str("\tdev "),
        }
        line.push_str(name);
    }

    /// The attributes, in the order of their codes.
    fn attributes(&self, r: &RouteReport, out: &mut dyn Out) -> io::Result<()> {
        let a = &*r.attrs;
        let mut say = |name: &str, value: &str| {
            let lines = attribute::lines(name, value);
            (lines.iter()).try_for_each(|line| out.line(code::ATTRIBUTE, line))
        };
        let to = a.next_hop_addr();
        let is_flow = matches!(net_of(r), Net::Flow(_));
        let found = self.recursive(r).filter(|_| !is_flow);
        if found == Some(true) {
            let table = self.table_of[usize::from(to.is_ipv6())].as_str();
            let labels = labels::asked_for(a);
            say("hostentry", &format!("via {to} table {table}{labels}"))?;
        }
        let from = LocalSource::of(r.peer);
        // Those of a label are the same whoever has it.
        if from != Some(LocalSource::Labeled) {
            say("preference", &preference(r).to_string())?;
        }
        let first = a.extra().and_then(|e| e.from);
        let way = self.ways.get(&r.used.target()).filter(|_| found.is_some());
        let came_with = a.extra().and_then(|e| e.cost.filter(|_| e.hops.is_some()));
        let is_found = |w: &&Way| w.gateway.is_some();
        let fixed = self.costs.get(&r.peer).copied();
        if let Some(cost) = fixed
            .or(way.filter(is_found).map(|w| w.cost))
            .or(came_with.filter(|_| first.is_some()))
        {
            say("local_metric", &metric(cost, "unknown"))?;
        }
        let source = match from {
            None => "BGP",
            Some(LocalSource::Originated) => "static",
            Some(LocalSource::Redistributed) if bird::is_direct(a.extra()) => "device",
            Some(LocalSource::Redistributed) => "inherit",
            Some(LocalSource::Aggregated) => "aggregated",
            Some(LocalSource::Learned) => a.extra().map_or("OSPF", bird::igp_source),
            Some(LocalSource::Labeled) => match self.kind(r) {
                Some("BGP") => "BGP",
                Some("Static") => "static",
                _ => "L3VPN",
            },
            Some(LocalSource::Crossed) => "L3VPN",
        };
        let told_by = first.or_else(|| a.extra().and_then(bird::told_by));
        if let Some(from) = told_by.or(from.is_none().then_some(r.peer)) {
            say("from", &from.to_string())?;
        }
        say("source", source)?;
        for (name, value) in a
            .extra()
            .map_or_else(Vec::new, |e| bird::labels::shown(e.label))
        {
            say(name, &value)?;
        }
        if let Net::Evpn(_, Evpn::Mac { .. }) = net_of(r)
            && let Some(segment) = bird::labels::segment(a.nlri_rest())
        {
            say("evpn_esi", &Segment(segment).to_string())?;
        }
        let next_hop = from.is_none() || a.next_hop_addr() != r.used.next_hop_addr();
        let next_hop = next_hop && !is_flow;
        bgp_attributes(
            a,
            (from.is_some() && first.is_none(), next_hop),
            self.ids.get(&r.peer),
            &mut say,
        )?;
        for (name, value) in a
            .extra()
            .map_or_else(Vec::new, |e| bird::shown(e, self.named))
        {
            if name != "from" {
                say(&name, &value)?;
            }
        }
        // BIRD's own numbers for its routes, of which there are none here.
        let number = r.path_id.map_or(0, |id| id.0);
        out.line(
            code::ROUTE_TYPE,
            &format!("\tInternal route handling values: 0L 0G 0S id {number}"),
        )
    }
}

/// `cost` as a command shows it, or `unknown` for what no protocol has said.
fn metric(cost: u32, unknown: &str) -> String {
    if cost < UNKNOWN_COST {
        cost.to_string()
    } else {
        unknown.to_owned()
    }
}

/// How the traffic to a route with `a` is dropped, if it is.
fn drops(a: &AttrSet) -> Option<&'static str> {
    if a.forward() != Forward::Discard {
        return None;
    }
    Hop::drops(a.next_hop_addr())
}

fn write_hop(line: &mut String, way: Option<&Way>, a: &AttrSet) {
    let gateway = way.and_then(|w| w.gateway);
    let interface = way.and_then(|w| w.interface.as_deref());
    if gateway == Some(FibHop::NO_GATEWAY) {
        line.push_str("\tdev ");
        line.push_str(interface.unwrap_or("---"));
        return;
    }
    line.push_str("\tvia ");
    text::address(line, gateway.unwrap_or(a.next_hop_addr()));
    line.push_str(" on ");
    line.push_str(interface.unwrap_or("---"));
    let mut within = way.map_or_else(String::new, |w| labels::within(w.encap));
    // Nothing but the route itself knows those of an Ethernet VPN.
    if a.forward() == Forward::Overlay {
        let own = labels::asked_for(a);
        within = if within.is_empty() {
            own
        } else {
            within + &own.replace(" mpls ", "/")
        };
    }
    line.push_str(&within);
    if way.is_some_and(|w| w.onlink) {
        line.push_str(" onlink");
    }
}

/// Those of BGP. A route of `ours` has only what policy gave it.
fn bgp_attributes(
    a: &AttrSet,
    (ours, next_hop): (bool, bool),
    from: Option<&RouterId>,
    say: &mut impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    if a.marks().origin == OriginSaid::Somebody {
        say("bgp_origin", origin(a.origin()).0)?;
    }
    if !ours || a.as_path().segments().next().is_some() {
        say("bgp_path", &PathText(a.as_path()).to_string())?;
    }
    if next_hop {
        say("bgp_next_hop", &a.next_hop_addr().to_string())?;
    }
    if let Some(med) = a.med() {
        say("bgp_med", &med.to_string())?;
    }
    if let Some(n) = a.local_pref().or((!ours).then_some(100)) {
        say("bgp_local_pref", &n.to_string())?;
    }
    if a.atomic_aggregate() {
        say("bgp_atomic_aggr", "")?;
    }
    if let Some(g) = a.aggregator() {
        say("bgp_aggregator", &format!("{} AS{}", g.address, g.asn.0))?;
    }
    let mut list = |name: &str, all: Vec<String>| {
        if all.is_empty() {
            Ok(())
        } else {
            say(name, &all.join(" "))
        }
    };
    let communities = a.communities().map(|c| Value::Pair(c.0).to_string());
    list("bgp_community", communities.collect())?;
    if let Some(r) = a.reflection() {
        // One that it came without is the neighbor's own ([`bgpfc_rib::Reflection`]).
        let ours = r.clusters.is_empty() && r.originator.as_ref() == from;
        let id = r.originator.filter(|_| !ours);
        list(
            "bgp_originator_id",
            id.iter().map(ToString::to_string).collect(),
        )?;
        let clusters = r.clusters.iter();
        let clusters = clusters.map(|c| Ipv4Addr::from_bits(c.0).to_string());
        list("bgp_cluster_list", clusters.collect())?;
    }
    list(
        "bgp_ext_community",
        (a.ext_communities())
            .map(|c| extended_text(u64::from_be_bytes(c.0)))
            .collect(),
    )?;
    let large =
        (a.large_communities()).map(|c| Value::Lc([c.global, c.local1, c.local2]).to_string());
    list("bgp_large_community", large.collect())?;
    list(
        "bgp_otc",
        a.otc().iter().map(|asn| asn.0.to_string()).collect(),
    )?;
    let labels = bird::labels::stack(a);
    let labels = labels.iter().filter(|_| !ours).map(ToString::to_string);
    let labels: Vec<String> = labels.collect();
    if !labels.is_empty() {
        list("bgp_mpls_label_stack", vec![labels.join("/")])?;
    }
    for u in a.unknown() {
        let octets = u.value.iter().map(|o| format!("{o:02x}")).collect();
        if u.code == labels::PMSI_TUNNEL
            && let Some(tunnel) = labels::tunnel(&u.value)
        {
            list("bgp_pmsi_tunnel", vec![tunnel])?;
            continue;
        }
        list(&format!("bgp_unknown_0x{:02x}", u.code), octets)?;
    }
    Ok(())
}

/// Nothing goes to who was asked about.
const NO_EXPORTS: &str =
    "Requested 'show route export' to protocols which aren't accepting exports at all.";

impl Session<'_> {
    /// Who `c` names, which routes go to.
    fn receiver(c: &Channel, v: &View, names: &HashMap<IpAddr, Arc<str>>) -> Result<To, Failed> {
        let written = v.config.bird.as_ref();
        let kernel = match written {
            Some(s) => (s.protocols.iter())
                .find(|p| p.kind == "Kernel" && *p.name == *c.protocol)
                .and_then(|p| p.channels.first().map(|c| &*c.name == "ipv4")),
            None if c.protocol == "kernel1" => Some(true),
            None if c.protocol == "kernel2" => Some(false),
            None => None,
        };
        let all = written.iter().flat_map(|b| &b.protocols);
        let is_pipe =
            |p: &&bgpfc_config::bird::Protocol| p.kind == "Pipe" && *p.name == *c.protocol;
        if let Some(at) = all.clone().position(|p| is_pipe(&p)) {
            return Ok(To::Pipe(at));
        }
        let mut igps = written.iter().flat_map(|b| b.igps()).enumerate();
        let is_it = |(_, p): &(usize, AnyIgp<'_>)| p.name == c.protocol;
        if let Some((at, p)) = igps.find(is_it) {
            let family = match p.export {
                [one] => Some(one.family),
                _ => None,
            };
            return Ok(To::Igp(ToIgp {
                at,
                source: p.source,
                family,
                tells_own: p.kind != IgpKind::Ospf,
            }));
        }
        Ok(match kernel {
            Some(true) => To::Kernel(AddressFamily::IPV4_UNICAST),
            Some(false) => To::Kernel(AddressFamily::IPV6_UNICAST),
            None => To::Neighbor(Session::neighbor(c, v, names)?),
        })
    }

    /// The neighbor that `c` names.
    fn neighbor(
        c: &Channel,
        v: &View,
        names: &HashMap<IpAddr, Arc<str>>,
    ) -> Result<IpAddr, Failed> {
        let mut found = names.iter().filter(|(_, n)| ***n == c.protocol);
        found.next().map(|(a, _)| *a).ok_or_else(|| {
            let mut all = v.config.bird.iter().flat_map(|b| &b.protocols);
            let is_one = all.any(|p| *p.name == *c.protocol);
            let text = if is_one {
                NO_EXPORTS.to_owned()
            } else {
                format!("syntax error, unexpected CF_SYM_UNDEFINED: {}", c.protocol)
            };
            Failed::Said(code::PARSE_ERROR, text)
        })
    }

    pub(super) fn routes(&self, r: &ShowRoute, out: &mut dyn Out) -> Done {
        // The coordinator and the RIB thread at the same time.
        let v = self.ask_view()?;
        let ways = control::rib_next_hops(self.ctx);
        let mut early = match (&r.tables, &r.exports, &r.channel_table, &r.to) {
            _ if r.protocol.is_some() => None,
            (Tables::Usual, None, None, Destination::Net(p)) => Some((*p, Which::Used)),
            (Tables::Usual, None, None, Destination::For(p)) => Some((*p, Which::Longest)),
            _ => None,
        }
        .map(|(p, which)| control::rib_routes(self.ctx, p.family(), Some(p), None, which));
        let v = v.get()?;
        let mut tables = tables::asked(r, &v)?;
        let names = Session::names(&v);
        let exports = match &r.exports {
            Some((how, c)) => Some((*how, Session::receiver(c, &v, &names)?)),
            None => None,
        };
        // The one of what a neighbor is sent has what it is sent.
        let (exports, of_channel) = match &r.channel_table {
            Some((true, c)) => (exports, Some(Session::neighbor(c, &v, &names)?)),
            Some((false, c)) => {
                let to = To::Neighbor(Session::neighbor(c, &v, &names)?);
                (Some((Exports::Exported, to)), None)
            }
            None => (exports, None),
        };
        self.fits(r, &v, exports, &names, &mut tables)?;
        // From here on by its number.
        let numbered = self.numbered(&r.to, &tables)?;
        let numbered = numbered.map(|to| ShowRoute { to, ..r.clone() });
        let r = numbered.as_ref().unwrap_or(r);
        // How many there are in all is known, and nothing of each need be looked at.
        let plain = r.to == Destination::All && r.filter.is_none() && r.protocol.is_none();
        if plain
            && exports.is_none()
            && of_channel.is_none()
            && r.stats == Stats::CountOnly
            && !r.filtered
        {
            return self.count(r, &v, &tables, out);
        }
        let started = self.time(v.started, self.usual.route.as_ref());
        let own = v.config.bird.as_deref();
        let declared = |n| own.and_then(|b| attribute(&b.symbols, n));
        let changed = |at: Instant| self.ago(at.elapsed(), self.usual.route.as_ref());
        let how = Told {
            declared: &declared,
            changed: &changed,
        };
        let mut shown = self.shown(r, names, started, ways.get()?, &how)?;
        let written = own.into_iter().flat_map(|b| &b.protocols);
        shown.table_of = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST]
            .map(|f| tables::name_of(&v.config, f));
        shown.kinds = written.clone().map(|p| p.kind).collect();
        shown.own = written.map(|p| Arc::clone(&p.name)).collect();
        let mut kernel = own.into_iter().flat_map(|b| &b.kernel);
        shown.leads_labels = kernel.any(|k| k.family == AddressFamily::LABELS);
        (shown.grouped, shown.costs) = (grouped(&v.config), costs(&v.config));
        let several = tables.len();
        let mut plane = 0;
        let mut total = Counts::default();
        let mut any = false;
        for listed in tables {
            let mut head = Head {
                name: match &r.channel_table {
                    Some((true, _)) => "import",
                    Some((false, _)) => "export",
                    None => &listed.name,
                },
                is_written: false,
                after_one: any,
            };
            let ctx = self.plane(listed.plane);
            if plane != listed.plane {
                shown.ways = ways_of(control::rib_next_hops(&ctx).get()?);
                plane = listed.plane;
            }
            shown.recursive = Recursive::of(config_of(&v.config, &listed.name), &listed.name);
            let of = (listed.holds, exports, of_channel, early.take());
            let mut c = self.one_table((&v, &ctx), &shown, &mut head, of, out)?;
            if exports.is_some() && r.stats != Stats::No {
                Session::count_all(r, &listed, &ctx, &mut c)?;
            }
            if r.stats != Stats::No {
                if r.stats == Stats::Yes {
                    head.write(out)?;
                }
                out.line(code::ROUTE, &counted(&c, &listed.name))?;
            }
            any |= head.is_written;
            total.add(&c);
        }
        if is_one(&r.to) && total.routes == 0 {
            return Err(Failed::Said(code::NO_ROUTE, "Network not found".to_owned()));
        }
        if r.stats != Stats::No && several > 1 {
            if any && r.stats == Stats::Yes {
                out.line(code::ROUTE, "")?;
            }
            return Ok((code::ROUTE_COUNT, in_all(&total, several)));
        }
        Ok(nothing())
    }

    /// The number that the one of `tables` has for the destination `to`, if that is no IP prefix.
    fn numbered(&self, to: &Destination, tables: &[Listed]) -> Result<Option<Destination>, Failed> {
        let (net, longest) = match to {
            Destination::Other(net) => (net, false),
            Destination::ForOther(net) => (net, true),
            _ => return Ok(None),
        };
        // There is one of each kind but for IP prefixes.
        let there = object(net).zip(tables.first());
        let found = there.map(|(key, t)| {
            let is_used = matches!(t.holds, Holds::Routes(_));
            is_used.then(|| control::rib_find(&self.plane(t.plane), key, longest).get())
        });
        match found.flatten().transpose()?.flatten() {
            Some(p) => Ok(Some(Destination::Net(p))),
            None => Err(Failed::Said(code::NO_ROUTE, "Network not found".to_owned())),
        }
    }

    /// Leave in `tables` those that `r` is about, whose protocols there are.
    fn fits(
        &self,
        r: &ShowRoute,
        v: &View,
        exports: Option<(Exports, To)>,
        names: &HashMap<IpAddr, Arc<str>>,
        tables: &mut Vec<Listed>,
    ) -> Result<(), Failed> {
        if let Some((
            _,
            To::Kernel(family)
            | To::Igp(ToIgp {
                family: Some(family),
                ..
            }),
        )) = exports
        {
            tables.retain(|t| t.holds == Holds::Routes(family));
        }
        // The ones that its channels have.
        let of = (r.exports.as_ref().map(|e| &e.1)).or(r.channel_table.as_ref().map(|t| &t.1));
        let of = of.map(|c| &c.protocol).or(r.protocol.as_ref());
        if let (Some(settings), Some(name), Some(_)) = (&v.config.bird, of, &r.exports)
            && r.tables != Tables::Usual
            && !tables.iter().any(|t| settings.has_table(name, &t.name))
        {
            return Err(Failed::Said(code::PARSE_ERROR, NO_TABLES.to_owned()));
        }
        if let (Some(settings), Some(name)) = (&v.config.bird, of)
            && r.tables == Tables::Usual
        {
            tables.retain(|t| settings.has_table(name, &t.name));
            // The first one of a pipe comes first.
            let mut its = settings.protocols.iter().filter(|p| *p.name == **name);
            let first = its.find_map(|p| p.pipe.as_ref());
            tables.sort_by_key(|t| first.is_some_and(|p| *p.table != *t.name));
            // The others by the channels that they are of.
            if let Some(p) = settings.protocol(name) {
                let of = |t: &Listed| p.channels.iter().position(|c| *c.table == *t.name);
                tables.sort_by_key(|t| of(t));
            }
        }
        if let Some((_, To::Neighbor(to))) = exports
            && r.tables == Tables::Usual
        {
            let up = |(a, b): &(IpAddr, Brief)| *a == to && b.state == State::Established;
            if !control::briefs(self.ctx)?.iter().any(up) {
                return Err(Failed::Said(code::PARSE_ERROR, NO_EXPORTS.to_owned()));
            }
        }
        if let Some(p) = &r.protocol {
            let is_other = match &v.config.bird {
                Some(b) => b.protocols.iter().any(|o| *o.name == **p),
                None => ["static1", "kernel1", "aggregate1"].contains(&p.as_str()),
            };
            if !is_other && !names.values().any(|n| **n == **p) {
                let text = format!("syntax error, unexpected CF_SYM_UNDEFINED: {p}");
                return Err(Failed::Said(code::PARSE_ERROR, text));
            }
        }
        Ok(())
    }

    /// Have `c` count every route of a table that was looked through for those that go
    /// somewhere: the RIB thread has given those alone.
    ///
    /// Time: O(1), and for a part of the table O(n), n its routes.
    fn count_all(
        r: &ShowRoute,
        table: &Listed,
        ctx: &control::Ctx,
        c: &mut Counts,
    ) -> Result<(), Failed> {
        let (Holds::Routes(family), false) = (table.holds, r.filtered) else {
            return Ok(());
        };
        let of = match r.to {
            Destination::All => {
                let t = control::rib_totals(ctx, family).get()?;
                (if r.primary { t.chosen } else { t.candidates }, t.chosen)
            }
            Destination::Net(p) | Destination::For(p) => {
                let which = match r.to {
                    Destination::For(_) => Which::Longest,
                    _ => Which::Used,
                };
                let all = control::rib_routes(ctx, family, Some(p), None, which).get()?;
                let n = all.iter().filter(|r| r.held.is_none()).count();
                (if r.primary { n.min(1) } else { n }, n.min(1))
            }
            _ => return Ok(()),
        };
        (c.routes, c.networks) = of;
        Ok(())
    }

    /// `show route count` alone.
    fn count(&self, r: &ShowRoute, v: &View, tables: &[Listed], out: &mut dyn Out) -> Done {
        let mut total = Counts::default();
        for table in tables {
            let c = match table.holds {
                Holds::Routes(family) => {
                    let t = control::rib_totals(&self.plane(table.plane), family).get()?;
                    let routes = if r.primary { t.chosen } else { t.candidates };
                    Counts {
                        shown: routes,
                        routes,
                        networks: t.chosen,
                    }
                }
                holds @ (Holds::Roas(_) | Holds::Aspas) => {
                    self.record_table((r, &v.config, holds), "", &mut |_| Ok(()), out)?
                }
                Holds::Nothing => Counts::default(),
            };
            out.line(code::ROUTE, &counted(&c, &table.name))?;
            total.add(&c);
        }
        if tables.len() > 1 {
            return Ok((code::ROUTE_COUNT, in_all(&total, tables.len())));
        }
        Ok(nothing())
    }

    /// What there is to validate with.
    pub(super) fn validity(&self) -> bird::Records {
        let Ok(r) = control::rpki_report(self.ctx) else {
            return bird::Records::default();
        };
        let own: VrpSet = r.config.own.iter().copied().collect();
        let status = r.status.as_ref();
        let theirs = status.and_then(|s| s.aspas.as_deref());
        let mut aspas = theirs.cloned().unwrap_or_default();
        r.config.own_aspas.iter().for_each(|a| aspas.add(a));
        let cache = status.and_then(|s| s.vrps.clone());
        bird::Records {
            vrps: cache.into_iter().chain([Arc::new(own)]).collect(),
            aspas,
        }
    }

    fn shown<'a>(
        &self,
        r: &'a ShowRoute,
        names: HashMap<IpAddr, Arc<str>>,
        started: String,
        ways: NextHopsReport,
        how: &Told<'a>,
    ) -> Result<Shown<'a>, Failed> {
        let (now, briefs) = (Instant::now(), control::briefs(self.ctx)?);
        let since = (briefs.iter()).map(|(addr, b)| {
            (
                *addr,
                self.ago(
                    now.saturating_duration_since(b.since),
                    self.usual.route.as_ref(),
                ),
            )
        });
        let ids = briefs
            .iter()
            .filter_map(|(addr, b)| Some((*addr, b.router_id?)));
        // Only a filter asks for it.
        let records = r.filter.as_ref().map(|_| self.validity());
        let records = records.unwrap_or_default();
        Ok(Shown {
            asked: r,
            neighbors: (names.iter()).map(|(a, n)| (Arc::clone(n), *a)).collect(),
            names,
            own: Vec::new(),
            kinds: Vec::new(),
            named: how.declared,
            changed: how.changed,
            links: Links::default(),
            since: since.collect(),
            started,
            ids: ids.collect(),
            grouped: HashMap::new(),
            costs: HashMap::new(),
            ways: ways_of(ways),
            recursive: Recursive::default(),
            leads_labels: false,
            records,
            table_of: Default::default(),
        })
    }

    /// One table with its name, if that was asked for or there is anything in it.
    fn one_table(
        &self,
        (v, ctx): (&View, &control::Ctx),
        shown: &Shown<'_>,
        head: &mut Head<'_>,
        (holds, exports, of_channel, early): OfTable,
        out: &mut dyn Out,
    ) -> Result<Counts, Failed> {
        let r = shown.asked;
        if r.tables != Tables::Usual {
            head.write(out)?;
        }
        let mut counts = Counts::default();
        match holds {
            Holds::Routes(family) => {
                let mut table = Table {
                    shown,
                    family,
                    head,
                    counts: &mut counts,
                    line: String::new(),
                };
                if let Some((how, To::Pipe(at))) = exports {
                    self.through_pipe(&mut table, (v, ctx), (how, at), out)?;
                } else {
                    Self::table(&mut table, ctx, (exports, of_channel), early, out)?;
                }
            }
            Holds::Roas(_) | Holds::Aspas => {
                let name = &mut |out: &mut dyn Out| head.write(out);
                return self.record_table((r, &v.config, holds), &shown.started, name, out);
            }
            Holds::Nothing => {}
        }
        Ok(counts)
    }

    /// The routes of one table.
    fn table(
        t: &mut Table<'_, '_>,
        ctx: &control::Ctx,
        (exports, of_channel): (Option<(Exports, To)>, Option<IpAddr>),
        early: Option<control::Later<Vec<RouteReport>>>,
        out: &mut dyn Out,
    ) -> Result<(), Failed> {
        let (r, family) = (t.shown.asked, t.family);
        if let Destination::Net(p) | Destination::For(p) = r.to {
            let which = match r.to {
                Destination::For(_) => Which::Longest,
                _ => Which::Used,
            };
            let ask = || control::rib_routes(ctx, family, Some(p), None, which);
            let routes = early.unwrap_or_else(ask).get()?;
            return t.network(&routes, exports, of_channel, out);
        }
        let within = match r.to {
            Destination::In(p) => Some(p),
            _ => None,
        };
        let which = match exports {
            Some((Exports::NoExport, To::Neighbor(peer))) => Which::Refused(peer),
            Some((Exports::Export | Exports::Exported, To::Neighbor(peer))) => {
                Which::Exported(peer)
            }
            Some((Exports::PreExport, To::Neighbor(peer))) => Which::Offered(peer),
            Some((Exports::PreExport, To::Kernel(_) | To::Igp(..))) => Which::Used,
            Some((Exports::NoExport, To::Igp(p))) => Which::NotTold(p.at, p.source, p.tells_own),
            Some((_, To::Igp(p))) => Which::Told(p.at),
            Some((Exports::NoExport, To::Kernel(_))) => Which::NotInstalled,
            Some((_, To::Kernel(_))) => Which::Installed,
            // `through_pipe` is for those.
            Some((_, To::Pipe(_))) => Which::Every,
            _ if r.filtered => Which::Held,
            _ if r.primary && of_channel.is_none() => Which::Used,
            _ => Which::Every,
        };
        let ask = |after| control::rib_routes(ctx, family, None, after, which);
        let mut next = Some(ask(within.and_then(before)));
        while let Some(page) = next.take() {
            let page = page.get()?;
            // Asked for now, to be there once this one is written.
            let last = page.last().filter(|_| page.len() >= PAGE);
            next = last.map(|l| ask(Some(l.prefix)));
            for network in page.chunk_by(|a, b| a.prefix == b.prefix) {
                let prefix = network[0].prefix;
                if let Some(p) = within {
                    if prefix > p && !p.covers(prefix.addr()) {
                        return Ok(());
                    }
                    if !p.contains(&prefix) {
                        continue;
                    }
                }
                t.network(network, exports, of_channel, out)?;
            }
        }
        Ok(())
    }

    /// The routes of one of the tables of the pipe in the place `at` that go through it, or do
    /// not: as they are in the other one.
    fn through_pipe(
        &self,
        t: &mut Table<'_, '_>,
        (v, ctx): (&View, &control::Ctx),
        (how, at): (Exports, usize),
        out: &mut dyn Out,
    ) -> Result<(), Failed> {
        let (r, family) = (t.shown.asked, t.family);
        let Some(settings) = v.config.bird.as_deref() else {
            return Ok(());
        };
        let (pipe, here) = (&settings.protocols[at], Arc::<str>::from(t.head.name));
        let Some(other) = pipe.pipe.as_ref().and_then(|p| match () {
            () if p.table == here => Some(&p.peer),
            () if p.peer == here => Some(&p.table),
            () => None,
        }) else {
            return Ok(());
        };
        // Those that came from there do not go back.
        let mut came: HashMap<Arc<str>, bool> = HashMap::new();
        let mut is_from_there = |r: &RouteReport| {
            let name = t.shown.name(r.peer, r.attrs.extra());
            *came.entry(name).or_insert_with_key(|name| {
                let from = pipes::home(settings, name, family);
                let last = from.and_then(|from| pipes::last(settings, from, &here));
                last.is_some_and(|p| p.name == pipe.name)
            })
        };
        let (one, start) = match r.to {
            Destination::Net(p) => (Some((p, Which::Used)), None),
            Destination::For(p) => (Some((p, Which::Longest)), None),
            Destination::In(p) => (None, before(p)),
            // No table with routes has any of the last.
            _ => (None, None),
        };
        let mut there = pipes::Cursor::new(self.plane(v.plane_of(other)), family, start);
        let mut after = start;
        loop {
            let (prefix, which) = one.map_or((None, Which::Every), |(p, w)| (Some(p), w));
            let page = control::rib_routes(ctx, family, prefix, after, which).get()?;
            for network in page.chunk_by(|a, b| a.prefix == b.prefix) {
                let prefix = network[0].prefix;
                if let Destination::In(p) = r.to {
                    if prefix > p && !p.covers(prefix.addr()) {
                        return Ok(());
                    }
                    if !p.contains(&prefix) {
                        continue;
                    }
                }
                let others = there.at(prefix)?;
                let mut routes = Vec::with_capacity(network.len());
                for r in network.iter().filter(|r| !is_from_there(r)) {
                    let id = |r: &RouteReport| {
                        (r.peer, r.path_id, r.attrs.extra().and_then(|e| e.source))
                    };
                    let copy = others.iter().find(|o| id(o) == id(r));
                    match (how, copy) {
                        (Exports::PreExport, _) | (Exports::NoExport, None) => {
                            routes.push(r.clone());
                        }
                        (Exports::Export | Exports::Exported, Some(c)) => {
                            routes.push(RouteReport {
                                best: r.best,
                                ..c.clone()
                            });
                        }
                        _ => {}
                    }
                }
                t.network(&routes, Some((how, To::Pipe(at))), None, out)?;
            }
            after = page.last().map(|l| l.prefix);
            if one.is_some() || page.len() < PAGE {
                return Ok(());
            }
        }
    }

    pub(super) fn own_routes(&self, name: Option<&str>, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let all = self.others(&v, &Protocols::All);
        let is_static = |o: &&Other| o.kind == "Static" && name.is_none_or(|n| *o.name == *n);
        let statics: Vec<&Other> = all.iter().filter(is_static).collect();
        if statics.is_empty() {
            return Err(Session::not_running("Static", name));
        }
        for (i, first) in statics.into_iter().enumerate() {
            if i > 0 {
                out.line(code::STATIC_ROUTE, "")?;
            }
            self.static_routes(&v, first, out)?;
        }
        Ok(nothing())
    }

    /// The routes that the static protocol `first` has.
    fn static_routes(&self, v: &View, first: &Other, out: &mut dyn Out) -> Result<(), Failed> {
        let settings = v.config.bird.as_ref();
        let is_it = |r: &&(Arc<str>, Vec<Vrp>)| *r.0 == *first.name;
        if let Some((_, roas)) = settings.and_then(|s| s.roas.iter().find(is_it)) {
            for r in roas {
                out.line(code::STATIC_ROUTE, &format!("{}\t", roa(*r)))?;
            }
            return Ok(());
        }
        let aspas = settings.iter().flat_map(|s| &s.aspas);
        if let Some((_, aspas)) = aspas.clone().find(|a| *a.0 == *first.name) {
            for (customer, _) in aspas {
                out.line(code::STATIC_ROUTE, &format!("{customer}\t"))?;
            }
            return Ok(());
        }
        let table = first.channels.first().map_or("", |c| &c.table);
        let there = control::rib_own(&self.plane(v.plane_of(table))).get()?;
        let own = statics_of(&v.config);
        let has_bfd = settings.is_some_and(|s| !s.bfd.is_empty());
        let sessions = has_bfd.then(|| self.ctx.igpd.sessions());
        let sessions = sessions.as_deref();
        for (net, p) in own.filter(|p| first.source.is_none() || p.1.source == first.source) {
            let is_there = |r: &RouteReport| {
                net_of(r) == net
                    && LocalSource::of(r.peer) == Some(LocalSource::Originated)
                    && r.attrs.extra().and_then(|e| e.source) == p.source
            };
            let dormant = if there.iter().any(is_there) {
                ""
            } else {
                " (dormant)"
            };
            let to = match &p.way {
                // BIRD does not say with which labels.
                Some(way) => match way.plain() {
                    config::Way::Gateway(a) => format!("\n\tvia {a}"),
                    way @ config::Way::At { .. } => format!("\n\tvia {}", placed(way)),
                    config::Way::Link(name) => format!("\n\tdev {name}"),
                    config::Way::Recursive(a) => format!("\trecursive {a}"),
                    // invariant: `plain` leaves none of them.
                    config::Way::Labeled(..) | config::Way::Lit(_) | config::Way::Alive(_) => {
                        String::new()
                    }
                    config::Way::Unreachable => "\tunreachable".to_owned(),
                    config::Way::Prohibit => "\tprohibited".to_owned(),
                    config::Way::Several(all) => {
                        let route = there.iter().find(|r| is_there(r));
                        let text = format!("{net}{}", each_way(all, route, sessions));
                        out.line(code::STATIC_ROUTE, &text)?;
                        continue;
                    }
                },
                None if p.discard => "\tblackhole".to_owned(),
                None if matches!(net, Net::Flow(_)) => String::new(),
                None => "\tunreachable".to_owned(),
            };
            let bfd = p.way.as_ref().map_or("", |way| with_bfd(way, sessions));
            let text = format!("{net}{to}{bfd}{dormant}");
            out.line(code::STATIC_ROUTE, &text)?;
        }
        Ok(())
    }
}

/// A router whose interface the file says.
fn placed(way: &config::Way) -> String {
    let config::Way::At {
        router,
        interface,
        onlink,
    } = way
    else {
        return String::new();
    };
    let onlink = if *onlink { " onlink" } else { "" };
    format!("{router}%{interface}{onlink}")
}

/// What there is to say of a way that BFD watches: it does while the router is on a network of ours,
/// with a session among `sessions`; without a `bfd` protocol, for `None`, it always would.
fn with_bfd(way: &config::Way, sessions: Option<&[OtherReport]>) -> &'static str {
    let is_it = |a: IpAddr, s: &OtherReport| scope::raw(s.0.remote) == scope::raw(a);
    let has_one = |a: &IpAddr| sessions.is_none_or(|all| all.iter().any(|s| is_it(*a, s)));
    if way.watched().iter().any(|w| has_one(&w.0)) {
        " (bfd)"
    } else {
        ""
    }
}

/// A line for each of the ways that a static route goes, `route` being that if it is there.
fn each_way(
    all: &[(config::Way, u16)],
    route: Option<&RouteReport>,
    sessions: Option<&[OtherReport]>,
) -> String {
    let hops = route.and_then(|r| r.attrs.extra()?.hops.as_deref());
    let hops = hops.into_iter().flatten().map(|w| w.hop.gateway);
    let there: Vec<IpAddr> = hops.chain(route.map(|r| r.attrs.next_hop_addr())).collect();
    let one = |(way, _): &(config::Way, u16)| {
        let (text, is_there) = match way.plain() {
            config::Way::Link(name) => {
                let is_it = |a: &IpAddr| scope::interface(*a).as_ref() == Some(name);
                (format!("dev {name}"), there.iter().any(is_it))
            }
            config::Way::Gateway(a) => (format!("via {a}"), there.contains(a)),
            way @ config::Way::At { router, .. } => {
                (format!("via {}", placed(way)), there.contains(router))
            }
            // The configuration has none of others here.
            _ => (String::new(), true),
        };
        let dormant = if is_there { "" } else { " (dormant)" };
        format!("\n\t{text}{}{dormant}", with_bfd(way, sessions))
    };
    all.iter().map(one).collect()
}

/// Whether one destination was asked for.
fn is_one(to: &Destination) -> bool {
    matches!(
        to,
        Destination::Net(_) | Destination::For(_) | Destination::Aspa(_)
    )
}

/// The last prefix there may be before those in `p`; `None` if there is none.
fn before(p: Prefix) -> Option<Prefix> {
    match p.addr() {
        IpAddr::V4(a) => Prefix::new(
            a.to_bits().checked_sub(1).map(Ipv4Addr::from_bits)?.into(),
            32,
        ),
        IpAddr::V6(a) => Prefix::new(
            a.to_bits().checked_sub(1).map(Ipv6Addr::from_bits)?.into(),
            128,
        ),
    }
}

fn counted(c: &Counts, table: &str) -> String {
    format!(
        "{} of {} routes for {} networks in table {table}",
        c.shown, c.routes, c.networks
    )
}

fn in_all(c: &Counts, tables: usize) -> String {
    format!(
        "Total: {} of {} routes for {} networks in {tables} tables",
        c.shown, c.routes, c.networks
    )
}

/// What of a table is to be shown: what it has, only what goes to somebody, only what came from
/// a neighbor, and its routes, if they were asked for already.
type OfTable = (
    Holds,
    Option<(Exports, To)>,
    Option<IpAddr>,
    Option<control::Later<Vec<RouteReport>>>,
);

/// The line with the name of a table.
struct Head<'a> {
    name: &'a str,
    /// Whether it stands there.
    is_written: bool,
    /// Whether another table was shown before.
    after_one: bool,
}

impl Head<'_> {
    fn write(&mut self, out: &mut dyn Out) -> io::Result<()> {
        if std::mem::replace(&mut self.is_written, true) {
            return Ok(());
        }
        if self.after_one {
            out.line(code::ROUTE, "")?;
        }
        out.line(code::ROUTE, &format!("Table {}:", self.name))
    }
}

/// A table that is being shown.
struct Table<'a, 'n> {
    shown: &'a Shown<'a>,
    family: AddressFamily,
    head: &'a mut Head<'n>,
    counts: &'a mut Counts,
    /// See [`Shown::write`].
    line: String,
}

impl Table<'_, '_> {
    /// The routes to one network.
    fn network(
        &mut self,
        routes: &[RouteReport],
        exports: Option<(Exports, To)>,
        of_channel: Option<IpAddr>,
        out: &mut dyn Out,
    ) -> Result<(), Failed> {
        let asked = self.shown.asked;
        // The label of the last one shown, 0 being none.
        let mut last = None;
        let used = routes.iter().filter(|r| r.held.is_some() == asked.filtered);
        let used = used.filter(|r| of_channel.is_none_or(|p| p == r.peer));
        let mut some = false;
        let mut best = None;
        for r in used {
            // The others are not even looked at.
            if asked.primary && !r.best {
                continue;
            }
            self.counts.routes += 1;
            self.counts.networks += usize::from(!some);
            some = true;
            // Only the best goes to a neighbor, and never back to who it is from.
            let goes = match exports {
                None | Some((_, To::Pipe(_))) => true,
                Some((_, to)) => r.best && to != To::Neighbor(r.peer),
            };
            let shows = if goes { self.shown.wants(r) } else { Shows::No };
            let changed = match shows {
                Shows::No => continue,
                // None is the best one there, which only one neighbor's are in.
                Shows::AsItIs if of_channel.is_some() => Some(RouteReport {
                    best: false,
                    ..r.clone()
                }),
                Shows::AsItIs => None,
                Shows::Changed(attrs) => Some(RouteReport { attrs, ..r.clone() }),
            };
            self.counts.shown += 1;
            if asked.stats != Stats::CountOnly {
                self.head.write(out)?;
                // What a pipe takes is a route anew.
                let is_there = !matches!(exports, Some((_, To::Pipe(_))));
                let best = best.get_or_insert_with(|| self.shown.best_of_groups(routes));
                let aside = is_there && self.shown.sets_aside(r, best);
                let r = changed.as_ref().unwrap_or(r);
                // One with another label is as if to another network.
                let label = labels::of(r).map_or(0, Label::to_u32);
                let first = last.replace(label) != Some(label);
                self.shown.write(r, (first, aside), &mut self.line, out)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A route that was looked for in a table is told from others by the configuration of its own
    /// table, wherever that stands in the file.
    #[test]
    fn a_table_goes_by_its_name_and_not_by_its_place() {
        let of = |tables: [&str; 2]| {
            let its = tables.map(|t| {
                format!(
                    "ipv4 table {t}; protocol static s{t} {{ igp table master4; ipv4 {{ table {t}; }};
                     route 10.0.0.0/8 recursive 192.0.2.{}; }}",
                    t.len()
                )
            });
            let text = format!(
                "router id 192.0.2.254; ipv4 table master4; {}",
                its.concat()
            );
            bgpfc_config::parse_str("t.conf", &text).unwrap_or_else(|e| panic!("{e}"))
        };
        for tables in [["a", "bcd"], ["bcd", "a"]] {
            let config = of(tables);
            for (table, last) in [("a", 1), ("bcd", 3)] {
                let its = config_of(&config, table);
                let ways: Vec<_> = statics_of(its).map(|(_, n)| n.way.clone()).collect();
                let to = IpAddr::from([192, 0, 2, last]);
                assert_eq!(ways, [Some(config::Way::Recursive(to))]);
            }
        }
    }
}
