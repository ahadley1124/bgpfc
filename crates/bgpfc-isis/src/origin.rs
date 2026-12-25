//! What we say: our own LSPs, and those of the LANs that we speak for.
//!
//! Implements: RFC 1142 §7.2.3 and §7.3.4 to §7.3.10; RFC 5302 §3 and §4 (prefixes that
//! change levels); RFC 5305, RFC 5308 and RFC 5120 (their TLVs).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;

use crate::circuit::Circuit;
use crate::engine::{Event, Isis, Output};
use crate::fragment::Item;
use crate::id::{Level, LspId, NodeId};
use crate::pdu::{self, Lsp};
use crate::tlv::{self, IPV6, Reach, STANDARD};

/// The type of the router in the flags of an LSP (§9.8): one of level 1 alone, or not.
const LEVEL_1_ROUTER: u8 = 1;
const LEVEL_2_ROUTER: u8 = 3;

impl Isis {
    /// Work out our LSPs anew, and say those that are not as they were.
    pub(crate) fn originate(&mut self, now: Instant, out: &mut Vec<Output>) {
        (self.originate_at, self.originated) = (None, Some(now));
        for level in self.config.levels.iter() {
            let size = self.lsp_size();
            let mut left_out = 0;
            let mut said = BTreeSet::new();
            let mut nodes = vec![(0, self.first(level), self.items(level))];
            let lans = self.circuits.values().filter(|c| self.speaks_for(c, level));
            nodes.extend(lans.map(|c| {
                (
                    c.number,
                    Vec::new(),
                    Self::lan_items(c, level, self.config.system),
                )
            }));
            for (lan, first, items) in nodes {
                let used = 27 + self.config.auth(level).len();
                let room = size - used;
                let domain = self.domain_mut(level);
                let fragments = domain.fragments.entry(lan).or_default();
                let head = room.saturating_sub(first.len());
                let (mut parts, lost) = fragments.divide(&items, head, room);
                left_out += lost;
                // §7.2.5: the first is always there, as without it the others do not count.
                let rest = parts.remove(&0).unwrap_or_default();
                parts.insert(0, [first, rest].concat());
                for (number, tlvs) in parts {
                    let id = LspId {
                        node: NodeId {
                            system: self.config.system,
                            lan,
                        },
                        number,
                    };
                    if !self.is_mute(level, id, now) {
                        self.say(level, id, &tlvs, now);
                        said.insert(id);
                    }
                }
            }
            if left_out > 0 {
                out.push(Output::Event(Event::Full { level, left_out }));
            }
            let domain = self.domain_mut(level);
            let gone: Vec<LspId> = domain.own.difference(&said).copied().collect();
            domain
                .fragments
                .retain(|lan, _| said.iter().any(|id| id.node.lan == *lan));
            for id in gone {
                self.domain_mut(level).own.remove(&id);
                self.purge(level, id, now);
            }
        }
    }

    /// Say `id` with `tlvs`, unless that is what everybody knows.
    fn say(&mut self, level: Level, id: LspId, tlvs: &[u8], now: Instant) {
        let flags = self.flags(level, id);
        let auth = self.config.auth(level);
        let domain = self.domain(level);
        let old = domain.db.get(&id);
        let floor = domain.floor.get(&id).copied();
        let known = old.map(crate::db::Entry::sequence);
        let build = |sequence: u32| {
            let header = Lsp {
                entry: tlv::Entry {
                    id,
                    lifetime: 0,
                    sequence,
                    checksum: 0,
                },
                flags,
            };
            let mut octets = header.begin(level);
            auth.begin(&mut octets);
            octets.extend(tlvs);
            octets
        };
        if let Some(old) = old.filter(|e| !e.purged && floor.is_none()) {
            let mut same = build(old.sequence());
            let kind = pdu::Kind::Lsp(level);
            kind.end(&mut same);
            auth.sign(kind, &mut same);
            if same == pdu::still(&old.octets) {
                return;
            }
        }
        // Less than the most there can be (`is_mute`).
        let octets = build(known.max(floor).map_or(1, |n| n + 1));
        self.domain_mut(level).floor.remove(&id);
        self.publish(level, id, octets, now);
    }

    fn flags(&self, level: Level, id: LspId) -> u8 {
        let two = self.config.levels.has(Level::Two);
        let mut flags = if two { LEVEL_2_ROUTER } else { LEVEL_1_ROUTER };
        // §9.8: these are of a meaning in the first LSP of a router alone.
        if id.number == 0 && !id.node.is_lan() {
            if self.is_overloaded(level) {
                flags |= pdu::OVERLOAD;
            }
            // §7.2.9.2: of level 1, for those who have no other way out of the area.
            if level == Level::One && self.results.attached.v4 {
                flags |= pdu::ATTACHED;
            }
        }
        flags
    }

    fn is_overloaded(&self, level: Level) -> bool {
        self.config.overload || self.domain(level).full
    }

    /// The TLVs that the first LSP of the router has before all others.
    fn first(&self, level: Level) -> Vec<u8> {
        let c = &self.config;
        let mut out = Vec::new();
        let areas: Vec<_> = c.areas.iter().map(tlv::area).collect();
        tlv::push_all(&mut out, tlv::AREAS, &[], areas.iter().map(|a| &a[..]));
        tlv::push(&mut out, tlv::PROTOCOLS, &self.protocols());
        if !c.hostname.is_empty() {
            tlv::push(&mut out, tlv::HOSTNAME, c.hostname.as_bytes());
        }
        if c.multi_topology {
            let bits = |topology: u16| {
                let attached = level == Level::One && self.results.attached.v6;
                match topology {
                    STANDARD => 0,
                    _ => {
                        (if self.is_overloaded(level) {
                            tlv::MT_OVERLOAD
                        } else {
                            0
                        }) | (if attached { tlv::MT_ATTACHED } else { 0 })
                    }
                }
            };
            let all: Vec<u8> = (self.topologies().iter())
                .flat_map(|t| (t | bits(*t)).to_be_bytes())
                .collect();
            tlv::push(&mut out, tlv::TOPOLOGIES, &all);
        }
        if let Some(id) = c.router_id {
            tlv::push(&mut out, tlv::ROUTER_ID, &id.octets());
        }
        // One TLV of each is enough to know a router by.
        let v4: Vec<u8> = (self.circuits.values().flat_map(|c| &c.config.v4))
            .take(63)
            .flat_map(|(a, _)| a.octets())
            .collect();
        if c.families.v4 && !v4.is_empty() {
            tlv::push(&mut out, tlv::ADDRESSES_V4, &v4);
        }
        // RFC 5308 §3: "MUST contain only the non-link-local IPv6 addresses".
        let v6: Vec<u8> = (self.circuits.values().flat_map(|c| &c.config.v6))
            .take(15)
            .flat_map(|(a, _)| a.octets())
            .collect();
        if c.families.v6 && !v6.is_empty() {
            tlv::push(&mut out, tlv::ADDRESSES_V6, &v6);
        }
        out
    }

    /// Whom and what the router leads to at `level`.
    fn items(&self, level: Level) -> BTreeMap<Item, Vec<u8>> {
        let mut out = BTreeMap::new();
        for circuit in self.circuits.values() {
            for (topology, node) in self.adjacent(circuit, level) {
                let item = Item::Neighbor(topology, node, circuit.config.index);
                out.insert(item, tlv::neighbor(node, circuit.config.metric));
            }
        }
        for reach in self.reached(level).values() {
            let mut octets = Vec::new();
            reach.write(&mut octets);
            out.insert(
                Item::Prefix(self.topology(&reach.prefix), reach.prefix),
                octets,
            );
        }
        out
    }

    /// The topology that `prefix` is of.
    pub(crate) fn topology(&self, prefix: &Prefix) -> u16 {
        if self.config.multi_topology && prefix.addr().is_ipv6() {
            IPV6
        } else {
            STANDARD
        }
    }

    /// The nodes that we are adjacent to on `circuit`, by topology (RFC 5120 §3).
    fn adjacent(&self, circuit: &Circuit, level: Level) -> Vec<(u16, NodeId)> {
        let mut out = Vec::new();
        for topology in self.topologies() {
            if circuit.is_lan() {
                let lan = circuit.designated(level);
                let any = circuit.up(level).any(|(_, a)| a.is_in(topology));
                out.extend(lan.filter(|_| any).map(|lan| (topology, lan)));
            } else {
                let all = circuit.up(level).filter(|(_, a)| a.is_in(topology));
                out.extend(all.map(|(_, a)| (topology, NodeId::router(a.system))));
            }
        }
        out
    }

    /// The prefixes that we tell of at `level`: those of our circuits, those of the other
    /// level, and those from outside. One that is several has the lowest metric.
    fn reached(&self, level: Level) -> BTreeMap<Prefix, Reach> {
        let mut out: BTreeMap<Prefix, Reach> = BTreeMap::new();
        for (prefix, metric) in self.own_prefixes(level) {
            let reach = Reach {
                prefix,
                metric,
                down: false,
                external: false,
                tag: 0,
            };
            let there = out.entry(prefix).or_insert(reach);
            there.metric = there.metric.min(metric);
        }
        // RFC 5302 §3.3: up go the routes of level 1 that we use, and down what the
        // operator wants there.
        for reach in &self.results.passed[level.index()] {
            out.entry(reach.prefix).or_insert(*reach);
        }
        if level == self.config.top() {
            for (prefix, e) in &self.externals {
                out.entry(*prefix).or_insert(Reach {
                    prefix: *prefix,
                    metric: e.metric,
                    down: false,
                    external: true,
                    tag: e.tag,
                });
            }
        }
        let families = self.config.families;
        out.retain(|p, _| families.has(p.afi()));
        out
    }

    /// The networks of our circuits of `level`, with what they cost.
    pub(crate) fn own_prefixes(&self, level: Level) -> impl Iterator<Item = (Prefix, u32)> {
        let circuits = self.circuits.values();
        circuits
            .filter(move |c| c.config.levels.has(level))
            .flat_map(|c| c.config.prefixes().map(|p| (p, c.config.metric)))
    }

    /// Who is on a LAN that we speak for: "links to all the systems on the broadcast
    /// subnetwork with a zero value" (§7.2.3).
    fn lan_items(
        circuit: &Circuit,
        level: Level,
        us: crate::id::SystemId,
    ) -> BTreeMap<Item, Vec<u8>> {
        let all = circuit.up(level).map(|(_, a)| a.system);
        all.chain([us])
            .map(NodeId::router)
            .map(|n| (Item::Neighbor(STANDARD, n, 0), tlv::neighbor(n, 0)))
            .collect()
    }
}
