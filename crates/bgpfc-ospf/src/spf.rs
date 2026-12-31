//! From the link state databases to the routes.
//!
//! Implements: RFC 2328 §16 (16.1 the shortest path tree of an area, 16.1.1 the
//! next hops, 16.2 inter-area routes, 16.4 routes from outside, 16.4.1, 16.8 equal
//! costs), §12.4.3 (what border routers tell); RFC 5340 §4.8; RFC 3101 §2.5, §3.1,
//! §3.2.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::Version;
use crate::body::{
    DOWN, ExternalBody, IntraPrefixBody, Link, LinkBody, NOT_UNICAST, PROPAGATE, RouterBody,
    RouterFlags, To, down_v2, read_asbr, read_network, read_summary,
};
use crate::config::{BACKBONE, ExternalRange, Kind, Role};
use crate::db::{Db, Seconds};
use crate::engine::{Event, Ospf, Output};
use crate::interface::Interface;
use crate::lsa::{INFINITY, LsType, LsaKey};
use crate::packet::Options;
use crate::table::{Hop, Path, PathKind, Table};

/// A router or a network in the graph of an area.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Vertex {
    /// By its number, and by its Designated Router. §16.1 step 3 has networks
    /// chosen first where the cost is the same.
    Network(u32, Ipv4Addr),
    Router(Ipv4Addr),
}

/// The LSAs of an area that make its graph.
#[derive(Default)]
struct Graph {
    routers: HashMap<Ipv4Addr, RouterBody>,
    /// The length of the prefix, and the routers attached.
    networks: BTreeMap<(u32, Ipv4Addr), (u8, Vec<Ipv4Addr>)>,
}

/// How to get to a router or network of an area.
#[derive(Clone, Debug, Default)]
struct Reach {
    cost: u32,
    hops: Vec<Hop>,
    /// What a router has for its own end of the last link of the way.
    entry: u32,
}

/// How far the routers and networks of an area are ([`Ospf::distances`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Distances {
    /// The routers, by Router ID.
    pub routers: BTreeMap<Ipv4Addr, u32>,
    /// The networks.
    pub networks: BTreeMap<(u32, Ipv4Addr), u32>,
}

/// A link of the graph.
struct Step {
    to: Vertex,
    metric: u32,
    /// What the router that it is from has for its own end of it, or the one that it is to if it
    /// is from a network.
    own: u32,
    /// What the router that it is to has.
    theirs: u32,
}

/// The shortest path tree of an area.
#[derive(Default)]
pub(crate) struct Tree {
    graph: Graph,
    reached: HashMap<Vertex, Reach>,
    /// In what order.
    sequence: Vec<Vertex>,
}

impl Tree {
    /// What it costs to get to `router`, by which hops, and what it has for its own end of the last
    /// link there.
    pub(crate) fn router(&self, router: Ipv4Addr) -> Option<(u32, &[Hop], u32)> {
        let reach = self.reached.get(&Vertex::Router(router))?;
        Some((reach.cost, &reach.hops, reach.entry))
    }

    /// The links that `router` tells of.
    pub(crate) fn links_of(&self, router: Ipv4Addr) -> &[Link] {
        self.graph.routers.get(&router).map_or(&[], |r| &r.links)
    }

    /// Whether a router that can be reached has `flag`.
    pub(crate) fn has_router_with(&self, flag: RouterFlags) -> bool {
        self.graph.routers.iter().any(|(router, body)| {
            body.flags.has(flag) && self.reached.contains_key(&Vertex::Router(*router))
        })
    }
}

/// How to get to an AS boundary router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Boundary {
    pub(crate) area: Ipv4Addr,
    /// Whether it is in another area.
    pub(crate) inter: bool,
    pub(crate) cost: u32,
    pub(crate) options: Options,
    pub(crate) hops: Vec<Hop>,
}

impl Boundary {
    /// §16.4.1: "Intra-area paths using non-backbone areas are always the most
    /// preferred", and among the others the cost decides.
    fn is_preferred(&self) -> bool {
        !self.inter && self.area != BACKBONE
    }

    /// Of several the one with the least counts; with `rfc1583` the cost alone decides.
    fn rank(&self, rfc1583: bool) -> (bool, u32, Reverse<Ipv4Addr>) {
        let is_other = !rfc1583 && !self.is_preferred();
        (is_other, self.cost, Reverse(self.area))
    }
}

/// The routes from outside whose way inside §16.4.1 prefers, and those with another.
type Inside = HashMap<Prefix, bool>;

/// What came of the last calculation besides the routes.
#[derive(Debug, Default)]
pub(crate) struct Results {
    /// The AS boundary routers that can be reached.
    pub(crate) boundary: BTreeMap<Ipv4Addr, Boundary>,
    /// What we tell the AS of the routes of not-so-stubby areas.
    pub(crate) translated: BTreeMap<Prefix, ExternalBody>,
    /// The areas that virtual links go through.
    pub(crate) transit: BTreeSet<Ipv4Addr>,
}

impl Graph {
    fn read(db: &Db, version: Version, now: Seconds) -> Graph {
        let mut graph = Graph::default();
        // RFC 5340 §4.8.1: all router-LSAs of one router are one, and "The Options
        // field and the router type bits ... should always be taken from the
        // router-LSA with the smallest Link State ID", which comes first.
        for (key, header, body) in db.live(version, LsType::ROUTER, now) {
            let Ok(body) = RouterBody::read(version, header.options, body) else {
                continue;
            };
            graph
                .routers
                .entry(key.router)
                .and_modify(|r| r.links.extend(&body.links))
                .or_insert(body);
        }
        for (key, _, body) in db.live(version, LsType::NETWORK, now) {
            if let Ok((len, _, routers)) = read_network(version, body) {
                graph.networks.insert((key.id, key.router), (len, routers));
            }
        }
        graph
    }

    /// The network that a link of `from` leads to, which has to have `from` on it.
    fn network(&self, id: u32, designated: Option<Ipv4Addr>, from: Ipv4Addr) -> Option<Vertex> {
        let range = match designated {
            Some(router) => (id, router)..=(id, router),
            None => (id, Ipv4Addr::UNSPECIFIED)..=(id, Ipv4Addr::BROADCAST),
        };
        let mut found = self.networks.range(range);
        found
            .find(|(_, (_, routers))| routers.contains(&from))
            .map(|((id, router), _)| Vertex::Network(*id, *router))
    }

    /// The links from `v` (§16.1 step 2 b: only those that lead back too).
    fn links(&self, v: Vertex, afi: Afi, version: Version) -> Vec<Step> {
        // RFC 5340 §4.8.1: routers that forward nothing for others lead nowhere.
        let forwards = |r: &RouterBody| {
            let needed = match (version, afi) {
                (Version::V2, _) => Options::default(),
                (Version::V3, Afi::Ipv4) => Options::ROUTER,
                (Version::V3, _) => Options::ROUTER.with(Options::V6),
            };
            r.options.has(needed)
        };
        match v {
            Vertex::Router(from) => {
                let links = self.routers.get(&from).into_iter().flat_map(|r| &r.links);
                links
                    .filter_map(|link| {
                        let (to, theirs) = match link.to {
                            To::Router(to, _) | To::Virtual(to, _) => {
                                let is_virtual = matches!(link.to, To::Virtual(..));
                                let back = |l: &&Link| match l.to {
                                    To::Router(r, _) => r == from && !is_virtual,
                                    To::Virtual(r, _) => r == from && is_virtual,
                                    _ => false,
                                };
                                let other = self.routers.get(&to).filter(|r| forwards(r))?;
                                (Vertex::Router(to), other.links.iter().find(back)?.own)
                            }
                            To::Network(id, designated) => (self.network(id, designated, from)?, 0),
                            To::Stub(_) => return None,
                        };
                        Some(Step {
                            to,
                            metric: link.metric.into(),
                            own: link.own,
                            theirs,
                        })
                    })
                    .collect()
            }
            Vertex::Network(id, designated) => {
                let routers = self.networks.get(&(id, designated)).map(|(_, r)| r);
                (routers.into_iter().flatten())
                    .filter_map(|r| {
                        let router = self.routers.get(r).filter(|x| forwards(x))?;
                        let back = router.links.iter().find(|l| match l.to {
                            To::Network(i, d) => i == id && d.is_none_or(|d| d == designated),
                            _ => false,
                        })?;
                        Some(Step {
                            to: Vertex::Router(*r),
                            metric: 0,
                            own: back.own,
                            theirs: back.own,
                        })
                    })
                    .collect()
            }
        }
    }
}

impl Ospf {
    /// Work out the routes from what the databases say.
    pub(crate) fn compute(&mut self, now: Instant, out: &mut Vec<Output>) {
        let seconds = self.seconds(now);
        // The backbone last, whose virtual links go through the others.
        let mut areas = self.active_areas();
        let has_backbone = areas.remove(&BACKBONE);
        let mut trees: BTreeMap<Ipv4Addr, Tree> = (areas.into_iter())
            .map(|area| (area, self.tree(area, seconds)))
            .collect();
        self.settle_virtual_links(&trees, now, out);
        if has_backbone {
            trees.insert(BACKBONE, self.tree(BACKBONE, seconds));
        }
        let transit = Ospf::transit_areas(&trees);
        let mut table = Table::default();
        for (area, tree) in &trees {
            self.intra_area(*area, tree, &mut table, seconds);
        }
        let border = self.is_border();
        // §16.2: "If the router has active attachments to multiple areas, only
        // backbone summary-LSAs are examined."
        let mut boundary: BTreeMap<Ipv4Addr, Vec<Boundary>> = BTreeMap::new();
        for (area, tree) in &trees {
            self.boundary_routers(*area, tree, &mut boundary);
            if !border || *area == BACKBONE {
                self.inter_area(*area, tree, &mut table, &mut boundary, seconds);
            }
        }
        for (area, tree) in &trees {
            if border && transit.contains(area) {
                self.transit_summaries((*area, tree), &mut table, &mut boundary, seconds);
            }
        }
        let rfc1583 = self.config.rfc1583;
        let best = |all: Vec<Boundary>| all.into_iter().min_by_key(|b| b.rank(rfc1583));
        let boundary: BTreeMap<Ipv4Addr, Boundary> = (boundary.into_iter())
            .filter_map(|(router, all)| Some((router, best(all)?)))
            .collect();
        let mut translated = BTreeMap::new();
        let mut inside = HashMap::new();
        self.externals(&boundary, &mut table, &mut inside, seconds);
        self.choose_translators(&trees, &boundary, now);
        for (area, tree) in &trees {
            let nssa = self
                .config
                .areas
                .get(area)
                .is_some_and(|a| a.kind.is_nssa());
            if nssa {
                let there = (*area, tree);
                self.nssa_externals(there, (&mut table, &mut inside), &mut translated, seconds);
            }
        }
        let routers = trees.values().map(|t| {
            let is_router = |v: &&Vertex| matches!(v, Vertex::Router(_));
            t.reached.keys().filter(is_router).count()
        });
        let routers = routers.sum();
        self.results = Results {
            boundary,
            translated,
            transit,
        };
        let changed = self.replace(table, out);
        out.push(Output::Event(Event::Computed {
            routers,
            routes: self.table.len(),
            changed,
        }));
    }

    /// Make `table` the table, and tell of what is another; how many are.
    fn replace(&mut self, table: Table, out: &mut Vec<Output>) -> usize {
        let old = std::mem::replace(&mut self.table, table);
        let before = out.len();
        let mut was = old.routes.iter().peekable();
        for (prefix, route) in &self.table.routes {
            while let Some((gone, _)) = was.next_if(|(p, _)| *p < prefix) {
                out.push(Output::Route(*gone, None));
            }
            let path = self.table.path(route);
            let same = was.next_if(|(p, _)| *p == prefix);
            if same.is_none_or(|(_, r)| old.path(r) != path) {
                out.push(Output::Route(*prefix, Some(path)));
            }
        }
        out.extend(was.map(|(gone, _)| Output::Route(*gone, None)));
        out.len() - before
    }

    /// The shortest path tree of `area` with us at its root (§16.1).
    fn tree(&self, area: Ipv4Addr, now: Seconds) -> Tree {
        let Some(db) = self.areas.get(&area) else {
            return Tree::default();
        };
        let version = self.config.version;
        let graph = Graph::read(db, version, now);
        let root = Vertex::Router(self.config.router);
        let mut reached: HashMap<Vertex, Reach> = HashMap::new();
        let mut candidates: HashMap<Vertex, Reach> = HashMap::new();
        // §16.1 (3): "If there is more than one, the network vertices must be chosen before the
        // router vertices". Among routers the last one found goes first.
        // NOTE(interop): so it does in BIRD, which without several paths keeps the first.
        let rank = |cost: u32, v: Vertex, found: u32| {
            Reverse((cost, matches!(v, Vertex::Router(_)), Reverse(found), v))
        };
        let (mut order, mut found, mut sequence) = (BinaryHeap::new(), 0, Vec::new());
        candidates.insert(root, Reach::default());
        order.push(rank(0, root, found));
        while let Some(Reverse((cost, _, _, v))) = order.pop() {
            // An entry that a better one came after.
            let Some(reach) = candidates.remove(&v).filter(|r| r.cost == cost) else {
                continue;
            };
            for step in graph.links(v, self.config.afi, version) {
                let (to, own) = (step.to, step.own);
                if reached.contains_key(&to) || to == root {
                    continue;
                }
                let cost = cost + step.metric;
                let known = candidates.get(&to).map(|r| r.cost);
                if known.is_some_and(|c| c < cost) {
                    continue;
                }
                let one = self.config.max_paths == 1;
                let hops = self.hops(area, (v, &reach), (to, own), now);
                if v == root && hops.is_empty() {
                    // A virtual link whose way has just gone, for one.
                    continue;
                }
                match candidates.get_mut(&to) {
                    Some(r) if r.cost == cost && one && !r.hops.is_empty() => {}
                    Some(r) if r.cost == cost => {
                        // Each once, here already: two links between every two routers of a
                        // chain would double them at each.
                        r.hops.extend(hops);
                        r.hops.sort_unstable();
                        r.hops.dedup();
                    }
                    _ => {
                        let entry = step.theirs;
                        candidates.insert(to, Reach { cost, hops, entry });
                        found += 1;
                        order.push(rank(cost, to, found));
                    }
                }
            }
            sequence.push(v);
            reached.insert(v, reach);
        }
        for r in reached.values_mut() {
            r.hops.sort_unstable();
            r.hops.dedup();
        }
        Tree {
            graph,
            reached,
            sequence,
        }
    }

    /// How far each router and network of `area` is that can be reached: a network by its
    /// number and its Designated Router.
    #[must_use]
    pub fn distances(&self, area: Ipv4Addr, now: Instant) -> Distances {
        let mut all = Distances::default();
        for (v, reach) in self.tree(area, self.seconds(now)).reached {
            match v {
                Vertex::Router(id) => all.routers.insert(id, reach.cost),
                Vertex::Network(id, router) => all.networks.insert((id, router), reach.cost),
            };
        }
        all
    }

    /// The next hops to `to` by way of `from` (§16.1.1). `own` is the end of the
    /// link that the router has of the two.
    fn hops(
        &self,
        area: Ipv4Addr,
        (from, reach): (Vertex, &Reach),
        (to, own): (Vertex, u32),
        now: Seconds,
    ) -> Vec<Hop> {
        let here = || self.interfaces.values().filter(|i| i.config.area == area);
        let version = self.config.version;
        let is_ours = |i: &&Interface| i.config.own_end(version) == own;
        let is_virtual = |i: &&Interface| match (i.config.kind, to) {
            (Kind::Virtual { router, .. }, Vertex::Router(to)) => router == to,
            _ => false,
        };
        match (from, to) {
            (Vertex::Router(root), Vertex::Router(to)) if root == self.config.router => here()
                .filter(|i| i.config.kind.is_of_pairs())
                .filter(is_ours)
                .filter_map(|i| {
                    let gateway = Some(self.address_on(i, to, None, now)?);
                    let interface = i.config.index;
                    Some(Hop { interface, gateway })
                })
                // By way of a virtual link it goes where that does (§16.3).
                .chain(
                    here()
                        .filter(is_ours)
                        .filter(is_virtual)
                        .flat_map(|i| i.via.clone()),
                )
                .collect(),
            (Vertex::Router(root), Vertex::Network(..)) if root == self.config.router => here()
                .filter(is_ours)
                .map(|i| Hop {
                    interface: i.config.index,
                    gateway: None,
                })
                .collect(),
            // "If the parent vertex is a network that directly connects the
            // calculating router to the destination router".
            (Vertex::Network(..), Vertex::Router(to)) => (reach.hops.iter())
                .filter_map(|hop| {
                    if hop.gateway.is_some() {
                        return Some(*hop);
                    }
                    let i = self.interfaces.get(&hop.interface)?;
                    let gateway = Some(self.address_on(i, to, Some(own), now)?);
                    Some(Hop { gateway, ..*hop })
                })
                .collect(),
            _ => reach.hops.clone(),
        }
    }

    /// The address of `router` on the link of `i`, `own` being what its router-LSA
    /// has for its end of that: the address in version 2, and the number of its interface in
    /// version 3.
    fn address_on(
        &self,
        i: &Interface,
        router: Ipv4Addr,
        own: Option<u32>,
        now: Seconds,
    ) -> Option<IpAddr> {
        let there = i.neighbors.get(&router);
        let neighbor = there.map(|n| n.address);
        if self.config.version == Version::V2 {
            return own.map(|a| IpAddr::V4(a.into())).or(neighbor);
        }
        // RFC 5340 §4.8.2: from its link-LSA, and RFC 5838 §2.5 has the IPv4
        // address there.
        let version = self.config.version;
        let number = own.or_else(|| there.map(|n| n.interface));
        let named = number.and_then(|n| {
            let e = i.db.get(&LsaKey::new(LsType::LINK, n, router))?;
            (!e.header(version, now).is_max_age()).then(|| e.lsa.body())
        });
        // One that it has said under another number is better than none.
        let any = || {
            let mut links = i.db.live(version, LsType::LINK, now);
            links.find(|(key, ..)| key.router == router).map(|l| l.2)
        };
        let told = named.or_else(any);
        let told = told.and_then(|body| LinkBody::read(self.config.afi, body).ok());
        match (told, self.config.afi) {
            (Some(body), _) => Some(body.address),
            (None, Afi::Ipv4) => None,
            (None, _) => neighbor,
        }
    }

    /// The second stage of §16.1, and the networks of the first.
    fn intra_area(&self, area: Ipv4Addr, tree: &Tree, table: &mut Table, now: Seconds) {
        let max = self.config.max_paths;
        let mut offer = |prefix: Prefix, reach: &Reach, metric: u32, router: Ipv4Addr| {
            let path = Path {
                kind: PathKind::IntraArea,
                cost: reach.cost + metric,
                external: 0,
                tag: 0,
                area,
                router,
                hops: reach.hops.clone(),
            };
            table.offer(prefix, &path, max);
        };
        if self.config.version == Version::V2 {
            let all = tree
                .sequence
                .iter()
                .filter_map(|v| tree.reached.get_key_value(v));
            for (v, reach) in all {
                match *v {
                    Vertex::Network(id, router) => {
                        let len = tree.graph.networks.get(&(id, router)).map(|(len, _)| *len);
                        let addr = Ipv4Addr::from(id).into();
                        if let Some(prefix) = len.and_then(|len| Prefix::new(addr, len)) {
                            offer(prefix, reach, 0, router);
                        }
                    }
                    Vertex::Router(router) => {
                        let body = tree.graph.routers.get(&router);
                        for link in body.into_iter().flat_map(|b| &b.links) {
                            if let To::Stub(prefix) = link.to {
                                offer(prefix, reach, link.metric.into(), router);
                            }
                        }
                    }
                }
            }
            return;
        }
        let Some(db) = self.areas.get(&area) else {
            return;
        };
        for (key, _, body) in db.live(Version::V3, LsType::INTRA_PREFIX, now) {
            let Ok(body) = IntraPrefixBody::read(self.config.afi, body) else {
                continue;
            };
            let v = match body.of.kind {
                LsType::ROUTER => Vertex::Router(body.of.router),
                LsType::NETWORK => Vertex::Network(body.of.id, body.of.router),
                _ => continue,
            };
            if let Some(reach) = tree.reached.get(&v) {
                for p in body
                    .prefixes
                    .iter()
                    .filter(|p| p.options & NOT_UNICAST == 0)
                {
                    offer(p.prefix, reach, p.metric.into(), key.router);
                }
            }
        }
    }

    /// The AS boundary routers of `area`.
    fn boundary_routers(
        &self,
        area: Ipv4Addr,
        tree: &Tree,
        out: &mut BTreeMap<Ipv4Addr, Vec<Boundary>>,
    ) {
        if !self.takes_externals(area) {
            return;
        }
        for (router, body) in &tree.graph.routers {
            let reach = tree.reached.get(&Vertex::Router(*router));
            if let Some(reach) = reach.filter(|_| body.flags.has(RouterFlags::BOUNDARY)) {
                out.entry(*router).or_default().push(Boundary {
                    area,
                    inter: false,
                    cost: reach.cost,
                    options: body.options,
                    hops: reach.hops.clone(),
                });
            }
        }
    }

    /// Routes to other areas, and to AS boundary routers there (§16.2).
    fn inter_area(
        &self,
        area: Ipv4Addr,
        tree: &Tree,
        table: &mut Table,
        boundary: &mut BTreeMap<Ipv4Addr, Vec<Boundary>>,
        now: Seconds,
    ) {
        let (version, afi) = (self.config.version, self.config.afi);
        let Some(db) = self.areas.get(&area) else {
            return;
        };
        // "look up the routing table entry for BR having Area A as its associated
        // area", which has to be a border router.
        let border = |router: Ipv4Addr| {
            let body = tree.graph.routers.get(&router)?;
            let reach = tree.reached.get(&Vertex::Router(router))?;
            let other = router != self.config.router && body.flags.has(RouterFlags::BORDER);
            other.then_some(reach)
        };
        let ranges = self.config.areas.values().flat_map(|a| &a.ranges);
        let ranges: Vec<Prefix> = ranges
            .filter(|_| self.is_border())
            .map(|r| r.prefix)
            .collect();
        for (key, header, body) in db.live(version, LsType::SUMMARY, now) {
            let Ok((prefix, metric, options)) = read_summary(version, afi, key.id, body) else {
                continue;
            };
            let options = options
                | if version == Version::V2 {
                    down_v2(header.options)
                } else {
                    0
                };
            if metric >= INFINITY || self.is_not_used(options) || ranges.contains(&prefix) {
                continue;
            }
            if let Some(reach) = border(key.router) {
                let path = Path {
                    kind: PathKind::InterArea,
                    cost: reach.cost + metric,
                    external: 0,
                    tag: 0,
                    area,
                    router: key.router,
                    hops: reach.hops.clone(),
                };
                table.offer(prefix, &path, self.config.max_paths);
            }
        }
        if !self.takes_externals(area) {
            return;
        }
        for (key, _, body) in db.live(version, LsType::ASBR_SUMMARY, now) {
            let Ok((router, metric)) = read_asbr(version, key.id, body) else {
                continue;
            };
            if metric >= INFINITY || router == self.config.router {
                continue;
            }
            if let Some(reach) = border(key.router) {
                boundary.entry(router).or_default().push(Boundary {
                    area,
                    inter: true,
                    cost: reach.cost + metric,
                    options: Options::default(),
                    hops: reach.hops.clone(),
                });
            }
        }
    }

    /// Whether a prefix of another router with these options is not for us: it is not for unicast,
    /// or came from a provider's edge and we are one ("the information from that LSA MUST NOT be
    /// used during the OSPF route calculation", RFC 4577 §4.2.5.1).
    fn is_not_used(&self, options: u8) -> bool {
        let is_edge = self.config.role == Role::ProviderEdge;
        options & NOT_UNICAST != 0 || is_edge && options & DOWN != 0
    }

    /// Routes from outside (§16.4).
    fn externals(
        &self,
        boundary: &BTreeMap<Ipv4Addr, Boundary>,
        table: &mut Table,
        inside: &mut Inside,
        now: Seconds,
    ) {
        let (version, afi) = (self.config.version, self.config.afi);
        for (key, header, body) in self.external.live(version, LsType::EXTERNAL, now) {
            // Steps 1 to 3.
            let Some(asbr) = boundary.get(&key.router).filter(|_| !self.is_own(*key)) else {
                continue;
            };
            let id = (key.id, header.options);
            let Ok(body) = ExternalBody::read(version, afi, id, body) else {
                continue;
            };
            if body.metric >= INFINITY || self.is_not_used(body.options) {
                continue;
            }
            let way = match body.forward {
                None => Some((asbr.cost, asbr.hops.clone(), asbr.is_preferred())),
                Some(to) => self.towards(to, None, table),
            };
            let Some((cost, hops, preferred)) = way else {
                continue;
            };
            let path = external_path(&body, (cost, hops), asbr.area, key.router);
            self.offer_external(body.prefix, &path, preferred, table, inside);
        }
    }

    /// Step 6 of §16.4, and of RFC 3101 §2.5: put `path` in for `prefix` if it is no worse than
    /// what is there. `preferred` is whether §16.4.1 prefers the way that it has inside.
    fn offer_external(
        &self,
        prefix: Prefix,
        path: &Path,
        preferred: bool,
        table: &mut Table,
        inside: &mut Inside,
    ) {
        // §16.4.1: "This section only applies when RFC1583Compatibility is set to "disabled"."
        let preferred = preferred || self.config.rfc1583;
        if let Some(here) = table.routes.get(&prefix).copied() {
            // a) and b).
            match (here.kind, here.external).cmp(&(path.kind, path.external)) {
                Ordering::Less => return,
                Ordering::Equal => {
                    // NOTE(interop): BIRD has one of several alike, but for `merge external`: of
                    // routers alike the one with the greatest Router ID, as RFC 3101 §2.5 (6) e)
                    // has it for those of an area.
                    let is_one = !self.config.merge_externals && here.cost == path.cost;
                    let is_greater = table.origins.get(here.origin).1 > path.router;
                    // c).
                    match (inside.get(&prefix), preferred) {
                        (Some(true), false) => return,
                        (Some(false), true) => drop(table.routes.remove(&prefix)),
                        _ if is_one && is_greater => return,
                        _ if is_one => drop(table.routes.remove(&prefix)),
                        _ => {}
                    }
                }
                Ordering::Greater => {}
            }
        }
        inside.insert(prefix, preferred);
        table.offer(prefix, path, self.config.max_paths);
    }

    /// The way to a forwarding address: its cost and hops, and whether §16.4.1
    /// prefers it. It has to be inside the AS, and `area` if there is one.
    fn towards(
        &self,
        to: IpAddr,
        area: Option<Ipv4Addr>,
        table: &Table,
    ) -> Option<(u32, Vec<Hop>, bool)> {
        let (_, route) = table.lookup(to)?;
        let path = table.path(route);
        if path.kind > PathKind::InterArea
            || area.is_some_and(|a| path.kind != PathKind::IntraArea || path.area != a)
        {
            return None;
        }
        let ours = |i: &Interface| i.config.addresses.iter().any(|(a, _)| *a == to);
        if self.interfaces.values().any(ours) {
            return None;
        }
        // On a network of ours it is the next hop itself.
        let hops = if path.hops.is_empty() {
            let on = |i: &&Interface| {
                let mut nets = i.config.addresses.iter();
                nets.any(|(a, len)| {
                    Prefix::new(*a, *len).is_some_and(|p| p.contains(&Prefix::host(to)))
                })
            };
            let i = self.interfaces.values().find(on)?;
            vec![Hop {
                interface: i.config.index,
                gateway: Some(to),
            }]
        } else {
            let there = |h: Hop| Hop {
                gateway: h.gateway.or(Some(to)),
                ..h
            };
            path.hops.into_iter().map(there).collect()
        };
        let preferred = path.kind == PathKind::IntraArea && path.area != BACKBONE;
        Some((path.cost, hops, preferred))
    }

    /// Whether we are the one that tells the rest of the AS of what is outside of `area`, whose
    /// tree this is.
    fn is_chosen(
        &self,
        area: Ipv4Addr,
        tree: &Tree,
        boundary: &BTreeMap<Ipv4Addr, Boundary>,
    ) -> bool {
        let Some(nssa) = (self.config.areas.get(&area)).and_then(|a| a.kind.nssa()) else {
            return false;
        };
        // RFC 3101 §3.1: the one with the highest Router ID, unless another always does, of
        // those that are "reachable both over the NSSA and as ASBRs over the AS's transit
        // topology".
        let is_before_us = |(router, body): (&Ipv4Addr, &RouterBody)| {
            *router != self.config.router
                && body.flags.has(RouterFlags::BORDER)
                && tree.reached.contains_key(&Vertex::Router(*router))
                && boundary.contains_key(router)
                && (body.flags.has(RouterFlags::TRANSLATOR) || *router > self.config.router)
        };
        self.is_border() && (nssa.always_translates || !tree.graph.routers.iter().any(is_before_us))
    }

    /// Settle whose external routes we tell the rest of the AS of.
    fn choose_translators(
        &mut self,
        trees: &BTreeMap<Ipv4Addr, Tree>,
        boundary: &BTreeMap<Ipv4Addr, Boundary>,
        now: Instant,
    ) {
        let mut all = BTreeMap::new();
        for (area, tree) in trees {
            if self.is_chosen(*area, tree, boundary) {
                all.insert(*area, None);
                continue;
            }
            // "it continues to perform its translation duties for the additional time interval".
            let kind = self.config.areas.get(area).and_then(|a| a.kind.nssa());
            let was = self.translators.get(area).filter(|_| self.is_border());
            if let Some((nssa, was)) = kind.zip(was) {
                let end = now + Duration::from_secs(nssa.stability.into());
                let end = was.map_or(end, |at| at.min(end));
                if end > now {
                    all.insert(*area, Some(end));
                }
            }
        }
        self.translators = all;
    }

    /// Whether we tell the rest of the AS of what is outside of the not-so-stubby area `area`.
    #[must_use]
    pub fn translates(&self, area: Ipv4Addr) -> bool {
        self.translators.contains_key(&area)
    }

    /// Routes from outside that came into a not-so-stubby area (RFC 3101 §2.5), and
    /// what we tell the rest of the AS of them (§3.2).
    fn nssa_externals(
        &self,
        (area, tree): (Ipv4Addr, &Tree),
        (table, inside): (&mut Table, &mut Inside),
        translated: &mut BTreeMap<Prefix, ExternalBody>,
        now: Seconds,
    ) {
        let (version, afi) = (self.config.version, self.config.afi);
        let (Some(db), Some(config)) = (self.areas.get(&area), self.config.areas.get(&area)) else {
            return;
        };
        let border = self.is_border();
        let is_translator = self.translates(area);
        let mut ranges: BTreeMap<Prefix, ExternalBody> = BTreeMap::new();
        let summaries = config.kind.stub().is_some_and(|s| s.summaries);
        for (key, header, body) in db.live(version, LsType::NSSA, now) {
            if self.is_own(*key) {
                continue;
            }
            let flags = tree.graph.routers.get(&key.router).map(|r| r.flags);
            let reach = tree.reached.get(&Vertex::Router(key.router));
            let edge = RouterFlags(RouterFlags::BOUNDARY.0 | RouterFlags::BORDER.0);
            let Some(reach) = reach.filter(|_| flags.is_some_and(|f| f.has(edge))) else {
                continue;
            };
            let id = (key.id, header.options);
            let Ok(body) = ExternalBody::read(version, afi, id, body) else {
                continue;
            };
            if body.metric >= INFINITY || self.is_not_used(body.options) {
                continue;
            }
            let propagate = body.options & PROPAGATE != 0;
            // Step 3: a default route that a border router put in is not for others.
            if body.prefix.prefix_len() == 0 && border && !(propagate && summaries) {
                continue;
            }
            let way = match body.forward {
                None => Some((reach.cost, reach.hops.clone(), true)),
                Some(to) => self.towards(to, Some(area), table),
            };
            let Some((cost, hops, _)) = way else {
                continue;
            };
            let path = external_path(&body, (cost, hops), area, key.router);
            // "Here intra-NSSA paths are equivalent to the intra-area paths of non-backbone regular
            // OSPF areas" (RFC 3101 §2.5 (6) c).
            self.offer_external(body.prefix, &path, true, table, inside);
            let is_default = body.prefix.prefix_len() == 0;
            if is_translator && propagate && body.forward.is_some() && !is_default {
                if let Some(range) = config.external_range(body.prefix) {
                    if range.advertise {
                        aggregate(&mut ranges, range, &path);
                    }
                    continue;
                }
                let new = ExternalBody { options: 0, ..body };
                let rank = |b: &ExternalBody| (b.type_2, b.metric, b.forward);
                let known = translated.entry(body.prefix).or_insert(new);
                if rank(&new) < rank(known) {
                    *known = new;
                }
            }
        }
        for (prefix, mut body) in ranges {
            // "1 is added to the Type-2 cost", and there is no more than `LSInfinity` less one.
            body.metric = (body.metric + u32::from(body.type_2)).min(INFINITY - 1);
            translated.insert(prefix, body);
        }
    }

    /// What `area` is told of the prefixes of other areas, with their costs
    /// (§12.4.3).
    pub(crate) fn summaries(&self, area: Ipv4Addr) -> BTreeMap<Prefix, u32> {
        let mut out: BTreeMap<Prefix, u32> = BTreeMap::new();
        for (prefix, route) in &self.table.routes {
            if route.kind > PathKind::InterArea || route.cost >= INFINITY {
                continue;
            }
            let (from, _) = *self.table.origins.get(route.origin);
            let inter = route.kind == PathKind::InterArea;
            // "if the next hops associated with this set of paths belong to Area A
            // itself, do not generate a summary-LSA"; and into the backbone go
            // routes of areas alone.
            let through = |h: &Hop| {
                let i = self.interfaces.get(&h.interface);
                i.is_some_and(|i| i.config.area == area)
            };
            if from == area
                || inter && area == BACKBONE
                || self.table.hops.get(route.hops).iter().any(through)
            {
                continue;
            }
            // §12.4.3: "the backbone's configured ranges should be ignored when originating
            // summary-LSAs into transit areas".
            let whole = !(inter || from == BACKBONE && self.is_transit_area(area));
            let ranges = self.config.areas.get(&from).filter(|_| whole);
            let range = (ranges.into_iter().flat_map(|a| &a.ranges))
                .filter(|r| r.prefix.contains(prefix))
                .max_by_key(|r| r.prefix.prefix_len());
            match range {
                Some(r) if !r.advertise => {}
                // "the largest of the costs" (§12.4.3).
                Some(r) => {
                    let cost = out.entry(r.prefix).or_default();
                    *cost = (*cost).max(route.cost);
                }
                None => drop(out.insert(*prefix, route.cost)),
            }
        }
        out
    }
}

/// Count a route in the one of `range` (RFC 3101 §3.2 step 3): of type 2 if any is, with the
/// highest of the metrics.
// NOTE(interop): step 3 has a route by itself go as it is where the range is its own prefix. Like
// BIRD this makes one of it all the same, without a forwarding address.
fn aggregate(all: &mut BTreeMap<Prefix, ExternalBody>, range: &ExternalRange, path: &Path) {
    let type_2 = path.kind == PathKind::External2;
    let metric = if type_2 { path.external } else { path.cost };
    let one = all.entry(range.prefix).or_insert(ExternalBody {
        prefix: range.prefix,
        options: 0,
        type_2,
        metric,
        forward: None,
        tag: range.tag,
    });
    match (one.type_2, type_2) {
        (true, false) => {}
        (false, true) => (one.type_2, one.metric) = (true, metric),
        _ => one.metric = one.metric.max(metric),
    }
}

/// Step 5 of §16.4.
fn external_path(
    body: &ExternalBody,
    (cost, hops): (u32, Vec<Hop>),
    area: Ipv4Addr,
    router: Ipv4Addr,
) -> Path {
    let (kind, cost, external) = if body.type_2 {
        (PathKind::External2, cost, body.metric)
    } else {
        (PathKind::External1, cost + body.metric, 0)
    };
    Path {
        kind,
        cost,
        external,
        tag: body.tag,
        area,
        router,
        hops,
    }
}
