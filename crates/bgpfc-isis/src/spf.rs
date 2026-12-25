//! The shortest paths, and the routes that follow.
//!
//! Implements: RFC 1142 §7.2.4 to §7.2.9 (links that both ends report, routers that are
//! overloaded, and the way out of an area); RFC 1195 §C (the algorithm of Dijkstra); RFC
//! 5305 §3 and §4; RFC 5302 §3.2 and §3.3; RFC 5308 §5; RFC 5120 §6.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::circuit::Who;
use crate::config::Families;
use crate::db::Entry;
use crate::engine::{Event, Isis, Output};
use crate::id::{Level, LspId, NodeId, SystemId};
use crate::pdu;
use crate::table::{Hop, PathKind, Table};
use crate::tlv::{self, IPV6, MAX_LINK_METRIC, MAX_PATH_METRIC, Reach, STANDARD};

/// What our LSPs need of the last calculation.
#[derive(Debug)]
pub(crate) struct Results {
    /// Whether there is a way to other areas.
    pub(crate) attached: Families,
    /// The prefixes that each level is told of by us for the other.
    pub(crate) passed: [Vec<Reach>; 2],
}

impl Default for Results {
    fn default() -> Results {
        Results {
            attached: Families {
                v4: false,
                v6: false,
            },
            passed: <[Vec<Reach>; 2]>::default(),
        }
    }
}

/// How we get to a node first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Via {
    /// It is a LAN that we are on.
    Lan(u32),
    /// Through this neighbor.
    Neighbor(u32, Who),
}

/// The nodes of a topology, by number.
#[derive(Default)]
struct Graph {
    numbers: HashMap<NodeId, usize>,
    ids: Vec<NodeId>,
    links: Vec<Vec<(NodeId, u32)>>,
    /// Those that nothing is to be sent through.
    overloaded: Vec<bool>,
}

/// A node that is reached: at what cost, and how.
type Reached = Vec<Option<(u32, Vec<Via>)>>;

impl Graph {
    fn number(&self, node: NodeId) -> Option<usize> {
        self.numbers.get(&node).copied()
    }

    fn leads_to(&self, from: usize, to: NodeId) -> bool {
        self.links[from].iter().any(|(n, _)| *n == to)
    }
}

impl Isis {
    /// The first LSP of `node`, if it is alive. §7.2.5: the others do not count without.
    fn first_lsp(&self, level: Level, node: NodeId, now: u32) -> Option<&Entry> {
        let first = self.domain(level).db.get(&LspId { node, number: 0 })?;
        (!first.purged && first.until > now).then_some(first)
    }

    fn graph(&self, level: Level, topology: u16, now: u32) -> Graph {
        let mut graph = Graph::default();
        for (id, entry) in &self.domain(level).db {
            if entry.purged || entry.until <= now {
                continue;
            }
            let node = id.node;
            let number = if let Some(number) = graph.number(node) {
                number
            } else {
                let Some(first) = self.first_lsp(level, node, now) else {
                    continue;
                };
                let topologies = first.tlvs().topologies();
                let bits = topologies.iter().find(|t| *t & 0x0fff == topology);
                let overloaded = match (node.is_lan(), topology) {
                    (true, _) => false,
                    (false, STANDARD) => first.flags() & pdu::OVERLOAD != 0,
                    (false, _) => bits.is_none_or(|t| t & tlv::MT_OVERLOAD != 0),
                };
                let number = graph.ids.len();
                graph.numbers.insert(node, number);
                graph.ids.push(node);
                graph.links.push(Vec::new());
                graph.overloaded.push(overloaded);
                number
            };
            // RFC 5120 §6: "The pseudo-node LSPs are used by all topologies".
            let of = if node.is_lan() { STANDARD } else { topology };
            graph.links[number].extend(entry.tlvs().neighbors(of));
        }
        graph
    }

    /// Our own links in `topology`: where each leads, what it costs, and how it is taken.
    fn links(&self, level: Level, topology: u16) -> Vec<(NodeId, u32, Via)> {
        let mut out = Vec::new();
        for (index, circuit) in &self.circuits {
            let metric = circuit.config.metric;
            if metric >= MAX_LINK_METRIC {
                continue;
            }
            if circuit.is_lan() {
                let lan = circuit.designated(level);
                out.extend(lan.map(|lan| (lan, metric, Via::Lan(*index))));
                continue;
            }
            let up = circuit.up(level).filter(|(_, a)| a.is_in(topology));
            out.extend(up.map(|(who, a)| {
                (
                    NodeId::router(a.system),
                    metric,
                    Via::Neighbor(*index, *who),
                )
            }));
        }
        out
    }

    /// The shortest paths to every node of `graph`.
    fn paths(&self, graph: &Graph, level: Level, topology: u16) -> Reached {
        let us = NodeId::router(self.config.system);
        let mut reached: Reached = vec![None; graph.ids.len()];
        let mut done = vec![false; graph.ids.len()];
        // LANs before routers of the same cost, which may be reached through them too.
        let mut queue = BinaryHeap::new();
        let offer = |reached: &mut Reached,
                     queue: &mut BinaryHeap<_>,
                     to: usize,
                     cost: u32,
                     via: &[Via]| {
            match &mut reached[to] {
                Some((old, _)) if *old < cost => return,
                Some((old, all)) if *old == cost => {
                    all.extend_from_slice(via);
                    all.sort_unstable();
                    all.dedup();
                    return;
                }
                entry => *entry = Some((cost, via.to_vec())),
            }
            queue.push(Reverse((cost, !graph.ids[to].is_lan(), to)));
        };
        for (node, metric, via) in self.links(level, topology) {
            // §7.2.8.2: a link counts if both of its ends report it.
            if let Some(to) = graph.number(node).filter(|n| graph.leads_to(*n, us)) {
                offer(&mut reached, &mut queue, to, metric, &[via]);
            }
        }
        while let Some(Reverse((cost, _, from))) = queue.pop() {
            if std::mem::replace(&mut done[from], true) || graph.overloaded[from] {
                continue;
            }
            let Some((_, via)) = reached[from].clone() else {
                continue;
            };
            let here = graph.ids[from];
            for (node, metric) in &graph.links[from] {
                // RFC 5305 §3: "MUST NOT be considered during the normal SPF computation".
                if *metric == MAX_LINK_METRIC || *node == us {
                    continue;
                }
                let Some(to) = graph.number(*node).filter(|n| graph.leads_to(*n, here)) else {
                    continue;
                };
                if done[to] {
                    continue;
                }
                let via = self.through(&via, *node, level, topology);
                let cost = cost.saturating_add(*metric).min(MAX_PATH_METRIC);
                offer(&mut reached, &mut queue, to, cost, &via);
            }
        }
        reached
    }

    /// How to get to `node`, which is behind one that is reached by `via`: a router on a
    /// LAN of ours is a neighbor itself.
    fn through(&self, via: &[Via], node: NodeId, level: Level, topology: u16) -> Vec<Via> {
        let mut out = Vec::new();
        for via in via {
            let Via::Lan(index) = via else {
                out.push(*via);
                continue;
            };
            let up = self
                .circuits
                .get(index)
                .into_iter()
                .flat_map(|c| c.up(level));
            let up = up.filter(|(_, a)| a.system == node.system && a.is_in(topology));
            out.extend(up.map(|(who, _)| Via::Neighbor(*index, *who)));
        }
        out
    }

    fn hops(&self, via: &[Via], afi: Afi) -> Vec<Hop> {
        let hop = |via: &Via| {
            let Via::Neighbor(interface, who) = via else {
                return None;
            };
            let circuit = self.circuits.get(interface)?;
            let gateway = circuit.gateway(circuit.adjacencies.get(who)?, afi)?;
            Some(Hop {
                interface: *interface,
                gateway: Some(gateway),
            })
        };
        via.iter().filter_map(hop).collect()
    }

    /// Work out all routes, and tell of those that changed.
    pub(crate) fn compute(&mut self, now: Instant, out: &mut Vec<Output>) {
        let clock = self.seconds(now);
        let mut table = Table::default();
        let mut results = Results::default();
        let mut routers = 0;
        for level in self.config.levels.iter() {
            self.offer_own(level, &mut table);
            let v6_apart = self.config.multi_topology && self.config.families.v6;
            let mut all = vec![(STANDARD, self.config.families)];
            if v6_apart {
                all[0].1.v6 = false;
                all.push((
                    IPV6,
                    Families {
                        v4: false,
                        v6: true,
                    },
                ));
            }
            for (topology, families) in all {
                let graph = self.graph(level, topology, clock);
                let reached = self.paths(&graph, level, topology);
                let there = graph.ids.iter().zip(&reached);
                let there = there.filter(|(n, r)| r.is_some() && !n.is_lan()).count();
                routers = routers.max(there);
                for afi in [Afi::Ipv4, Afi::Ipv6] {
                    if families.has(afi) {
                        self.offer(level, (topology, afi), (&graph, &reached), &mut table);
                    }
                }
                if level == Level::Two && self.leads_out(&graph, &reached, clock) {
                    results.attached.v4 |= topology == STANDARD;
                    results.attached.v6 |= families.v6;
                }
            }
        }
        self.pass_on(&table, &mut results);
        if (results.attached, &results.passed) != (self.results.attached, &self.results.passed) {
            self.changed(now);
        }
        self.results = results;
        self.tell(table, routers, out);
    }

    /// What we tell each level of the other. RFC 5302 §3.3: "L1L2 routers SHOULD only
    /// advertise in their L2 LSP those L1 routes that they use for forwarding
    /// themselves", which did not come down from level 2; and down goes what the operator
    /// wants there, marked (§3).
    fn pass_on(&self, table: &Table, results: &mut Results) {
        if !Level::ALL.iter().all(|l| self.config.levels.has(*l)) {
            return;
        }
        for (prefix, path) in table.iter() {
            let (to, down) = match path.kind {
                PathKind::Level1 => (Level::Two, false),
                PathKind::Level2 | PathKind::Level2Down if self.config.leak.has(&prefix) => {
                    (Level::One, true)
                }
                _ => continue,
            };
            results.passed[to.index()].push(Reach {
                prefix,
                metric: path.cost,
                down,
                external: false,
                tag: 0,
            });
        }
    }

    /// The networks that we are on ourselves.
    fn offer_own(&self, level: Level, table: &mut Table) {
        let kind = match level {
            Level::One => PathKind::Level1,
            Level::Two => PathKind::Level2,
        };
        for (prefix, metric) in self.own_prefixes(level) {
            if self.config.families.has(prefix.afi()) {
                table.offer(prefix, (kind, metric, self.config.system), &[], 1);
            }
        }
    }

    /// Whether a router of another area can be reached (§7.2.9.2).
    fn leads_out(&self, graph: &Graph, reached: &Reached, now: u32) -> bool {
        let routers = graph.ids.iter().zip(reached);
        let mut routers = routers.filter(|(node, at)| at.is_some() && !node.is_lan());
        routers.any(|(node, _)| {
            self.first_lsp(Level::Two, *node, now).is_some_and(|e| {
                let areas = e.tlvs().areas();
                !areas.iter().any(|a| self.config.areas.contains(a))
            })
        })
    }

    /// Offer `table` the prefixes of `afi` of every router that is reached.
    fn offer(
        &self,
        level: Level,
        (topology, afi): (u16, Afi),
        (graph, reached): (&Graph, &Reached),
        table: &mut Table,
    ) {
        let max = self.config.max_paths;
        let mut nearest: Option<(u32, SystemId, Vec<Hop>)> = None;
        for (id, entry) in &self.domain(level).db {
            let Some(number) = graph.number(id.node).filter(|_| !id.node.is_lan()) else {
                continue;
            };
            let Some((cost, via)) = &reached[number] else {
                continue;
            };
            if entry.purged {
                continue;
            }
            let hops = self.hops(via, afi);
            // Without an address of the family there it goes nowhere.
            if hops.is_empty() {
                continue;
            }
            let system = id.node.system;
            let tlvs = entry.tlvs();
            let v4 = (afi == Afi::Ipv4).then(|| tlvs.prefixes_v4());
            let v6 = (afi != Afi::Ipv4).then(|| tlvs.prefixes_v6(topology));
            for reach in v4.into_iter().flatten().chain(v6.into_iter().flatten()) {
                // RFC 5305 §4: "a metric larger then MAX_PATH_METRIC ... this prefix MUST
                // NOT be considered during the normal SPF computation".
                if reach.metric > MAX_PATH_METRIC || is_link_local(&reach.prefix) {
                    continue;
                }
                let kind = match (level, reach.down) {
                    (Level::One, false) => PathKind::Level1,
                    (Level::One, true) => PathKind::Level1Down,
                    // RFC 5302 §3.3: "It is RECOMMENDED that implementations ignore the
                    // up/down bit in L2 LSPs", and RFC 5308 §5 has an order for it.
                    (Level::Two, true) if afi != Afi::Ipv4 => PathKind::Level2Down,
                    (Level::Two, _) => PathKind::Level2,
                };
                let cost = cost.saturating_add(reach.metric).min(MAX_PATH_METRIC);
                table.offer(reach.prefix, (kind, cost, system), &hops, max);
            }
            let leads_out = id.number == 0 && is_attached(entry, topology);
            if leads_out && !graph.overloaded[number] {
                match &mut nearest {
                    Some((best, ..)) if *best < *cost => {}
                    Some((best, _, all)) if *best == *cost => all.extend(hops),
                    _ => nearest = Some((*cost, system, hops)),
                }
            }
        }
        // §7.2.9.1: one of level 1 alone leaves the area by the nearest router of level 2.
        if self.config.levels.has(Level::Two) {
            return;
        }
        if let (Some((cost, system, hops)), Some(all)) = (nearest, Prefix::default_route(afi)) {
            table.offer(all, (PathKind::Attached, cost, system), &hops, max);
        }
    }

    /// Put `table` in the place of the old one, and tell of what is not the same.
    fn tell(&mut self, table: Table, routers: usize, out: &mut Vec<Output>) {
        let old = std::mem::replace(&mut self.table, table);
        let mut changed = 0;
        for (prefix, _) in old.iter().filter(|(p, _)| self.table.get(p).is_none()) {
            changed += 1;
            out.push(Output::Route(prefix, None));
        }
        for (prefix, path) in self.table.iter() {
            if old.get(&prefix).as_ref() != Some(&path) {
                changed += 1;
                out.push(Output::Route(prefix, Some(path)));
            }
        }
        out.push(Output::Event(Event::Computed {
            routers,
            routes: self.table.len(),
            changed,
        }));
    }
}

/// Whether the router whose first LSP `first` is leads to other areas in `topology`.
fn is_attached(first: &Entry, topology: u16) -> bool {
    if topology == STANDARD {
        return first.flags() & pdu::ATTACHED != 0;
    }
    let all = first.tlvs().topologies();
    all.iter()
        .any(|t| t & 0x0fff == topology && t & tlv::MT_ATTACHED != 0)
}

/// RFC 5308 §2: "Link-local prefixes MUST NOT be advertised using this TLV."
fn is_link_local(prefix: &Prefix) -> bool {
    matches!(prefix.addr(), std::net::IpAddr::V6(a) if a.is_unicast_link_local())
}
