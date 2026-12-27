//! Links through an area to another router of the backbone (virtual links): whether there is a way,
//! what it costs and where it goes, and what routes come of the areas in between.
//!
//! Implements: RFC 2328 §15, §16.3; RFC 5340 §4.4.3.9 and §4.7 (the addresses of version 3).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;

use crate::Version;
use crate::body::{IntraPrefixBody, LOCAL_ADDRESS, RouterFlags, To, read_asbr, read_summary};
use crate::config::{BACKBONE, InterfaceConfig, Kind};
use crate::db::Seconds;
use crate::engine::{Ospf, Output};
use crate::interface::Interface;
use crate::lsa::{INFINITY, LsType};
use crate::neighbor::State;
use crate::spf::{Boundary, Tree};
use crate::table::{Hop, Table};

/// The least that is an address and no number of an interface: 1.0.0.0.
const LEAST_ADDRESS: u32 = 1 << 24;

/// How to get to the other end of a virtual link.
struct Way {
    /// "The cost of a virtual link is not configured": that of the way (§15).
    cost: u16,
    /// Our address, and that of the other end.
    ends: (IpAddr, IpAddr),
    hops: Vec<Hop>,
}

impl Ospf {
    /// Whether `area` is one that a virtual link of ours goes through, and that link is in use:
    /// bit V of our router-LSA there (§12.4.1).
    pub(crate) fn is_way_through(&self, area: Ipv4Addr) -> bool {
        self.interfaces.values().any(|i| {
            matches!(i.config.kind, Kind::Virtual { transit, .. } if transit == area)
                && i.neighbors
                    .values()
                    .any(crate::neighbor::Neighbor::is_adjacent)
        })
    }

    /// The areas that carry traffic for others: some router of theirs has bit V (§16.1 step 2,
    /// `TransitCapability`).
    pub(crate) fn transit_areas(trees: &BTreeMap<Ipv4Addr, Tree>) -> BTreeSet<Ipv4Addr> {
        let has_one = |(area, tree): &(&Ipv4Addr, &Tree)| {
            **area != BACKBONE && tree.has_router_with(RouterFlags::VIRTUAL)
        };
        trees.iter().filter(has_one).map(|(a, _)| *a).collect()
    }

    /// Whether `area` carries traffic for others.
    #[must_use]
    pub fn is_transit_area(&self, area: Ipv4Addr) -> bool {
        self.results.transit.contains(&area)
    }

    /// The virtual link that a packet of `router`, which came in from `area`, belongs to (§8.2).
    pub(crate) fn virtual_link(
        &self,
        area: Ipv4Addr,
        router: Ipv4Addr,
        instance: u8,
    ) -> Option<u32> {
        let its = Kind::Virtual {
            transit: area,
            router,
        };
        let mut all = self.interfaces.iter();
        let found = all.find(|(_, i)| {
            i.config.kind == its && i.config.has_link && i.config.instance == instance
        });
        found.map(|(index, _)| *index)
    }

    /// The address of ours that a virtual link through `area` has in version 3, and whether it is
    /// told of there with the bit LA already: "one of its global scope IPv6 interface addresses"
    /// (RFC 5340 §4.4.3.9).
    pub(crate) fn global_address(&self, area: Ipv4Addr) -> Option<IpAddr> {
        let here = |i: &&Interface| i.config.area == area;
        let there = self.interfaces.values().filter(here);
        let all = there.chain(self.interfaces.values());
        let mut all = all.flat_map(|i| &i.config.addresses).map(|(a, _)| *a);
        all.next()
    }

    /// Look which virtual links have a way through their area, `trees` being those of all areas
    /// but the backbone (§15: "the virtual link is up" as long as its other end is reachable).
    pub(crate) fn settle_virtual_links(
        &mut self,
        trees: &BTreeMap<Ipv4Addr, Tree>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let kinds = self.interfaces.iter().map(|(n, i)| (*n, i.config.kind));
        let all: Vec<(u32, Kind)> = kinds.collect();
        let seconds = self.seconds(now);
        for (index, kind) in all {
            let Kind::Virtual { transit, router } = kind else {
                continue;
            };
            let tree = trees.get(&transit).filter(|_| self.is_border());
            match tree.and_then(|t| self.way(transit, router, t, seconds)) {
                Some(way) => self.virtual_link_up(index, way, now, out),
                None => self.virtual_link_down(index, now, out),
            }
        }
    }

    fn way(&self, transit: Ipv4Addr, router: Ipv4Addr, tree: &Tree, now: Seconds) -> Option<Way> {
        let (cost, hops, entry) = tree.router(router)?;
        let first = self.interfaces.get(&hops.first()?.interface)?;
        // §15: one whose way costs more than a link can has none.
        let cost = u16::try_from(cost).ok().filter(|c| *c < u16::MAX)?;
        let ends = if self.config.version == Version::V2 {
            let is_address = |n: &u32| *n >= LEAST_ADDRESS;
            // A link without addresses has none to go to either: any other of the router does.
            let to = Some(entry).filter(is_address).or_else(|| {
                let links = tree.links_of(router).iter();
                let mut others = links.filter_map(|l| match l.to {
                    To::Network(..) | To::Router(..) => Some(l.own),
                    _ => None,
                });
                others.find(is_address)
            })?;
            (first.config.source, IpAddr::V4(to.into()))
        } else {
            (
                self.global_address(transit)?,
                self.told_address(transit, router, now)?,
            )
        };
        let hops = hops.to_vec();
        Some(Way { cost, ends, hops })
    }

    /// The global address that `router` tells `area` of for its virtual links (RFC 5340 §4.7).
    fn told_address(&self, area: Ipv4Addr, router: Ipv4Addr, now: Seconds) -> Option<IpAddr> {
        let all = self.areas.get(&area)?;
        let all = all.live(self.config.version, LsType::INTRA_PREFIX, now);
        let its = all.filter(|(key, ..)| key.router == router);
        let bodies = its.filter_map(|(.., body)| IntraPrefixBody::read(self.config.afi, body).ok());
        let mut prefixes = bodies
            .filter(|b| b.of.kind == LsType::ROUTER)
            .flat_map(|b| b.prefixes);
        let found = prefixes
            .find(|p| p.options & LOCAL_ADDRESS != 0 && p.prefix == Prefix::host(p.prefix.addr()));
        found.map(|p| p.prefix.addr())
    }

    fn virtual_link_up(&mut self, index: u32, way: Way, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let (source, to) = way.ends;
        let config = InterfaceConfig {
            has_link: true,
            cost: way.cost,
            source,
            everybody: Some(to),
            ..i.config.clone()
        };
        let is_new = !i.config.has_link;
        if is_new {
            *i = Interface::new(config, now);
        } else if i.config != config {
            i.config = config;
        } else {
            i.via = way.hops;
            return;
        }
        i.via = way.hops;
        self.changed(now);
        if is_new {
            self.interface_changed(index, out);
        }
    }

    fn virtual_link_down(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get(&index).filter(|i| i.config.has_link) else {
            return;
        };
        let routers: Vec<Ipv4Addr> = i.neighbors.keys().copied().collect();
        for router in routers {
            let why = "no way through the area";
            self.set_state(index, router, State::Down, why, now, out);
        }
        if let Some(i) = self.interfaces.get_mut(&index) {
            let config = InterfaceConfig {
                has_link: false,
                cost: 0,
                everybody: None,
                ..i.config.clone()
            };
            *i = Interface::new(config, now);
        }
        self.changed(now);
        self.interface_changed(index, out);
    }

    /// §16.3: "examine the transit areas to see whether they provide any better (shorter) paths"
    /// to what the backbone leads to.
    pub(crate) fn transit_summaries(
        &self,
        (area, tree): (Ipv4Addr, &Tree),
        table: &mut Table,
        boundary: &mut BTreeMap<Ipv4Addr, Vec<Boundary>>,
        now: Seconds,
    ) {
        let (version, afi) = (self.config.version, self.config.afi);
        let Some(db) = self.areas.get(&area) else {
            return;
        };
        let max = self.config.max_paths;
        for (key, _, body) in db.live(version, LsType::SUMMARY, now) {
            let summary = read_summary(version, afi, key.id, body);
            let Ok((prefix, metric, _)) = summary else {
                continue;
            };
            // Steps 1, 2 and 4.
            let there = tree.router(key.router);
            let there = there.filter(|_| metric < INFINITY && key.router != self.config.router);
            if let Some((cost, hops, _)) = there {
                table.improve(prefix, (cost + metric, hops), BACKBONE, max);
            }
        }
        for (key, _, body) in db.live(version, LsType::ASBR_SUMMARY, now) {
            let Ok((router, metric)) = read_asbr(version, key.id, body) else {
                continue;
            };
            let there = tree.router(key.router);
            let there = there.filter(|_| metric < INFINITY && key.router != self.config.router);
            let known = boundary.get_mut(&router).into_iter().flatten();
            let known = known.filter(|b| b.area == BACKBONE);
            for (b, (cost, hops, _)) in known.zip(there) {
                let cost = cost + metric;
                if cost < b.cost {
                    (b.cost, b.hops) = (cost, hops.to_vec());
                } else if cost == b.cost {
                    b.hops.extend_from_slice(hops);
                    b.hops.sort_unstable();
                    b.hops.dedup();
                }
            }
        }
    }
}
