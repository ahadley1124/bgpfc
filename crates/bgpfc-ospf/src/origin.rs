//! What we say ourselves: what our links are, what other areas have, and what we
//! know from outside.
//!
//! What is to be said is worked out whole, and compared with what our LSAs in the
//! database say, so that no event can be forgotten.
//!
//! Implements: RFC 2328 §12.4 (when and what), §12.4.3.1 (stub areas), §13.4, §14.1;
//! RFC 5340 §4.4.3; RFC 3101 §2.4, §2.7, §3.1 and §3.2; RFC 6987 §2.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::Version;
use crate::body::{
    DOWN, DOWN_V2, ExternalBody, IntraPrefixBody, LOCAL_ADDRESS, Link, LinkBody, NOT_UNICAST,
    PROPAGATE, PrefixInfo, RouterBody, RouterFlags, To, write_asbr, write_network, write_summary,
};
use crate::config::{AreaKind, BACKBONE, External, Kind, Manner, Role};
use crate::engine::{At, Ospf};
use crate::interface::{Interface, InterfaceState};
use crate::lsa::{FIRST_SEQUENCE, INFINITY, LAST_SEQUENCE, LsType, Lsa, LsaHeader, LsaKey};

/// `MinLSInterval` (§B), in seconds.
const MIN_INTERVAL: u32 = 5;
/// Prefixes in one intra-area-prefix-LSA. RFC 5340 §4.4.3.9: "the list of prefixes
/// can be spread across multiple".
const PREFIXES: usize = 60;
/// `MaxLinkMetric` (RFC 6987 §2).
const MAX_LINK_METRIC: u16 = 0xffff;

/// What the LSAs about outside depend on besides the routes themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Basis {
    /// Whether an area takes AS-external-LSAs.
    normal: bool,
    /// The not-so-stubby areas, with the address of ours that traffic is to come
    /// to.
    nssa: Vec<(Ipv4Addr, Option<IpAddr>)>,
    border: bool,
}

/// The Link State IDs of our LSAs in version 3, where one "simply serves to
/// distinguish" (RFC 5340 §4.4.3.4).
#[derive(Debug, Default)]
pub(crate) struct Numbers {
    by_prefix: BTreeMap<(LsType, Prefix), u32>,
    by_number: BTreeMap<u32, (LsType, Prefix)>,
}

impl Numbers {
    /// That of our LSA of `kind` about `prefix`.
    fn of(&mut self, kind: LsType, prefix: Prefix) -> u32 {
        let next = self.by_number.last_key_value().map_or(1, |(n, _)| n + 1);
        let n = *self.by_prefix.entry((kind, prefix)).or_insert(next);
        self.by_number.entry(n).or_insert((kind, prefix));
        n
    }

    fn free(&mut self, kind: LsType, prefix: Prefix) {
        if let Some(n) = self.by_prefix.remove(&(kind, prefix)) {
            self.by_number.remove(&n);
        }
    }

    fn prefix(&self, key: LsaKey) -> Option<Prefix> {
        let found = self.by_number.get(&key.id);
        found.filter(|(kind, _)| *kind == key.kind).map(|(_, p)| *p)
    }
}

/// An LSA to be.
struct Draft {
    at: At,
    key: LsaKey,
    options: u8,
    body: Vec<u8>,
}

impl Ospf {
    /// Whether we are in several areas, the backbone among them.
    // NOTE(interop): RFC 2328 §3.3 has no word of the backbone, without which a
    // border router could reach nothing. Like FRR's default and BIRD, by RFC 3509
    // §2.2, a router is one only if it is attached to the backbone.
    #[must_use]
    pub fn is_border(&self) -> bool {
        let areas = self.active_areas();
        areas.len() > 1 && areas.contains(&BACKBONE)
    }

    /// The areas that we are in.
    pub(crate) fn active_areas(&self) -> BTreeSet<Ipv4Addr> {
        if self.config.manner == Manner::Bird {
            self.config.areas.keys().copied().collect()
        } else {
            self.interfaces.values().map(|i| i.config.area).collect()
        }
    }

    fn key(&self, kind: LsType, id: u32) -> LsaKey {
        LsaKey::new(kind, id, self.config.router)
    }

    /// The options in the header of an LSA for `area`, of which version 3 has
    /// none.
    fn header_options(&self, area: Ipv4Addr) -> u8 {
        match self.config.version {
            // The N-bit is the P-bit there, which only NSSA-LSAs have.
            Version::V2 => u8::from(self.takes_externals(area)) * 2,
            Version::V3 => 0,
        }
    }

    /// See to it that our LSAs say what is so.
    pub(crate) fn originate(&mut self, now: Instant) {
        self.originate_at = None;
        let drafts = self.drafts(now);
        let wanted: BTreeSet<(At, LsaKey)> = drafts.iter().map(|d| (d.at, d.key)).collect();
        let gone: Vec<(At, LsaKey)> = self.own.difference(&wanted).copied().collect();
        for (at, key) in gone {
            self.expire(at, key, now);
        }
        self.own = wanted;
        for draft in drafts {
            self.say(&draft, false, now);
        }
        self.originate_externals(now);
    }

    /// Install and flood `draft` unless the database says so already. An LSA is not
    /// told anew within [`MIN_INTERVAL`] (§12.4), unless `at_once`.
    fn say(&mut self, draft: &Draft, at_once: bool, now: Instant) {
        let version = self.config.version;
        let seconds = self.seconds(now);
        let mut sequence = FIRST_SEQUENCE;
        if let Some(old) = self.db(draft.at).and_then(|db| db.get(&draft.key)) {
            let header = old.lsa.header(version);
            let same = old.lsa.body() == draft.body && header.options == draft.options;
            if same && !old.leaving && !at_once {
                return;
            }
            // One that nobody has seen can be taken back; and a neighbor that saw it takes
            // no other within a second (§13 step 5 a).
            let due = (old.arrived + MIN_INTERVAL).max(old.told + 2);
            if !at_once && !old.leaving && old.told > 0 && seconds < due {
                let due = self.instant(due);
                self.originate_at = Some(self.originate_at.map_or(due, |at| at.min(due)));
                return;
            }
            // §12.1.6: before the numbers begin again the LSA has to be gone.
            if header.sequence == LAST_SEQUENCE {
                self.expire(draft.at, draft.key, now);
                return;
            }
            sequence = header.sequence + 1;
        }
        let header = LsaHeader {
            age: 0,
            options: draft.options,
            key: draft.key,
            sequence,
            checksum: 0,
            len: 0,
        };
        let lsa = Lsa::build(version, header, &draft.body);
        let header = lsa.header(version);
        if self.install(draft.at, lsa, now) {
            self.disturb(draft.at, draft.key, None, now);
        }
        self.flood(draft.at, draft.key, &header, None, now);
    }

    /// Say the same as before, with the next number (§12.4, event 1).
    pub(crate) fn refresh(&mut self, at: At, key: LsaKey, now: Instant) {
        let version = self.config.version;
        let Some(e) = self.db(at).and_then(|db| db.get(&key)) else {
            return;
        };
        let draft = Draft {
            at,
            key,
            options: e.lsa.header(version).options,
            body: e.lsa.body().to_vec(),
        };
        self.say(&draft, true, now);
    }

    /// Somebody had these LSAs of ours, all in one Update, newer than what we know of: from
    /// before we started, or what another says in our name (§13.4). Say what is so
    /// with a higher number, or have them flushed.
    ///
    /// Time: O(n + k log n), n the LSAs that we should have and k those of `own`.
    pub(crate) fn answer_own(&mut self, own: BTreeSet<(At, LsaKey)>, now: Instant) {
        if own.is_empty() {
            return;
        }
        let mut drafts = BTreeMap::new();
        for d in self.drafts(now) {
            drafts.entry((d.at, d.key)).or_insert(d);
        }
        for (at, key) in own {
            let prefix = matches!(key.kind, LsType::EXTERNAL | LsType::NSSA)
                .then(|| self.external_prefix(at, key))
                .flatten();
            let all = prefix.map_or_default(|p| self.external_drafts(p));
            let external =
                (all.into_iter().filter_map(|(_, d)| d)).find(|d| (d.at, d.key) == (at, key));
            match external.or_else(|| drafts.remove(&(at, key))) {
                Some(draft) => self.say(&draft, true, now),
                None => self.expire(at, key, now),
            }
        }
    }

    /// Every LSA that we should have but those about [`Ospf::externals`].
    fn drafts(&mut self, now: Instant) -> Vec<Draft> {
        let mut out = Vec::new();
        for area in self.active_areas() {
            self.draft_router(area, &mut out);
            if self.config.version == Version::V3 {
                self.draft_router_prefixes(area, &mut out);
            }
            if self.is_border() {
                self.draft_summaries(area, &mut out);
            }
        }
        for i in self.interfaces.values().filter(|i| i.config.speaks()) {
            self.draft_network(i, now, &mut out);
        }
        let mut translated = self.results.translated.clone();
        translated.retain(|prefix, _| !self.externals.contains_key(prefix));
        for (prefix, body) in translated {
            let (id, options) = match self.config.version {
                Version::V2 => (id_v2(prefix, |_| false), 2),
                Version::V3 => (self.numbers.of(LsType::EXTERNAL, prefix), 0),
            };
            out.push(Draft {
                at: At::As,
                key: self.key(LsType::EXTERNAL, id),
                options,
                body: body.write(self.config.version),
            });
        }
        out
    }

    /// Whether the network of `i` leads to others: we are adjacent to its
    /// Designated Router, or are it and adjacent to somebody (§12.4.1.2).
    fn is_transit(&self, i: &Interface) -> bool {
        let full = crate::neighbor::Neighbor::is_adjacent;
        match i.state {
            InterfaceState::Designated => i.neighbors.values().any(full),
            InterfaceState::Backup | InterfaceState::Other => {
                i.designated_neighbor(self.config.version).is_some_and(full)
            }
            _ => false,
        }
    }

    fn draft_router(&self, area: Ipv4Addr, out: &mut Vec<Draft>) {
        let version = self.config.version;
        let normal = self.takes_externals(area);
        let kind = self.config.areas.get(&area).and_then(|a| a.kind.nssa());
        let nssa = kind.is_some();
        let always = kind.is_some_and(|n| n.always_translates);
        // §A.4.2; RFC 3101 §3.1: "All NSSA border routers must set the E-bit in the
        // Type-1 router-LSAs of their directly attached non-stub areas", and in the NSSA they have an NSSA-LSA of
        // their own, the default route.
        let of_nssa = self.config.areas.values().any(|a| a.kind.is_nssa());
        let boundary = !self.externals.is_empty() && (normal || nssa)
            || self.is_border() && (of_nssa && normal || nssa);
        let flags = RouterFlags::default()
            .with_if(self.is_border(), RouterFlags::BORDER)
            .with_if(boundary, RouterFlags::BOUNDARY)
            .with_if(self.is_way_through(area), RouterFlags::VIRTUAL)
            // RFC 3101 §B: bit Nt, of one that always translates.
            .with_if(self.is_border() && always, RouterFlags::TRANSLATOR);
        let mut links = Vec::new();
        for i in self.interfaces.values().filter(|i| i.config.area == area) {
            self.links(i, &mut links);
        }
        if version == Version::V2 {
            links.extend(self.stubnets(area).map(|p| Link {
                to: To::Stub(p.prefix),
                own: 0,
                metric: p.metric,
            }));
        }
        let body = RouterBody {
            flags,
            options: self.options(area),
            links,
        };
        let id = match version {
            Version::V2 => self.config.router.to_bits(),
            Version::V3 => 0,
        };
        out.push(Draft {
            at: At::Area(area),
            key: self.key(LsType::ROUTER, id),
            options: self.header_options(area),
            body: body.write(version),
        });
    }

    /// The networks that the configuration has us tell `area` of.
    fn stubnets(&self, area: Ipv4Addr) -> impl Iterator<Item = PrefixInfo> {
        let all = self.config.areas.get(&area).into_iter();
        all.flat_map(|a| &a.stubnets).filter_map(|s| {
            Some(PrefixInfo {
                prefix: s.prefix,
                options: 0,
                metric: s.cost?,
            })
        })
    }

    /// [`prefixes`], but for those that the configuration has something else for.
    fn told_prefixes(&self, i: &Interface, skip: usize) -> impl Iterator<Item = PrefixInfo> {
        let area = self.config.areas.get(&i.config.area);
        prefixes(i, skip).filter(move |p| area.is_none_or(|a| a.tells(p.prefix)))
    }

    /// The links that `i` stands for (§12.4.1, RFC 5340 §4.4.3.2).
    fn links(&self, i: &Interface, out: &mut Vec<Link>) {
        let version = self.config.version;
        let c = &i.config;
        // RFC 6987 §2: others go around a router all of whose links are this dear.
        let metric = if self.config.stub_router {
            MAX_LINK_METRIC
        } else {
            c.cost
        };
        let own = c.own_end(version);
        let transit = self.is_transit(i);
        if c.kind.is_of_pairs() {
            let full = i.neighbors.values().filter(|n| n.is_adjacent());
            out.extend(full.map(|n| Link {
                to: To::Router(n.router, n.interface),
                own,
                metric,
            }));
        } else if matches!(c.kind, Kind::Virtual { .. }) {
            // §12.4.1.3.
            let full = i.neighbors.values().filter(|n| n.is_adjacent());
            out.extend(full.map(|n| Link {
                to: To::Virtual(n.router, n.interface),
                own,
                metric,
            }));
        } else if transit {
            let to = match version {
                Version::V2 => To::Network(i.designated.to_bits(), None),
                Version::V3 => match i.designated_neighbor(version) {
                    Some(n) => To::Network(n.interface, Some(n.router)),
                    None => To::Network(c.index, Some(self.config.router)),
                },
            };
            out.push(Link { to, own, metric });
        }
        if version == Version::V2 {
            let first = usize::from(transit);
            out.extend(self.told_prefixes(i, first).map(|p| Link {
                to: To::Stub(p.prefix),
                own: 0,
                metric: p.metric,
            }));
        }
    }

    /// The network-LSA and the link-LSA of `i` (§12.4.2, RFC 5340 §4.4.3.3,
    /// §4.4.3.8), and the prefixes of its network.
    fn draft_network(&self, i: &Interface, now: Instant, out: &mut Vec<Draft>) {
        let version = self.config.version;
        let c = &i.config;
        let options = self.options(c.area);
        // RFC 5340 §4.7: "a link-LSA SHOULD NOT be originated for a virtual link".
        let is_virtual = matches!(c.kind, Kind::Virtual { .. });
        let has_none = is_virtual || c.no_link_lsa && c.kind.is_of_pairs();
        if version == Version::V3 && !has_none {
            let prefixes = c.addresses.iter().filter_map(|(addr, len)| {
                let prefix = Prefix::new(*addr, *len)?;
                Some(PrefixInfo {
                    prefix,
                    options: 0,
                    metric: 0,
                })
            });
            // RFC 5838 §2.5: for IPv4 it is our IPv4 address that is needed.
            let address = match (self.config.afi, c.addresses.first()) {
                (Afi::Ipv4, Some((addr, _))) => *addr,
                _ => c.source,
            };
            let body = LinkBody {
                priority: c.priority,
                options,
                address,
                prefixes: prefixes.collect::<BTreeSet<_>>().into_iter().collect(),
            };
            out.push(Draft {
                at: At::Link(c.index),
                key: self.key(LsType::LINK, c.index),
                options: 0,
                body: body.write(),
            });
        }
        if i.state != InterfaceState::Designated || !self.is_transit(i) {
            return;
        }
        let full: Vec<_> = (i.neighbors.values()).filter(|n| n.is_adjacent()).collect();
        let mut routers = vec![self.config.router];
        routers.extend(full.iter().map(|n| n.router));
        // What each has on the link, ours with it.
        let mut on_link: Vec<LinkBody> = Vec::new();
        if version == Version::V3 {
            let seconds = self.seconds(now);
            let ids: Vec<(u32, Ipv4Addr)> = (full.iter().map(|n| (n.interface, n.router)))
                .chain([(c.index, self.config.router)])
                .collect();
            for (key, _, body) in i.db.live(version, LsType::LINK, seconds) {
                if ids.contains(&(key.id, key.router)) {
                    on_link.extend(LinkBody::read(self.config.afi, body));
                }
            }
        }
        let all = on_link.iter().fold(options, |all, l| all.with(l.options));
        let (id, len) = match c.source {
            IpAddr::V4(a) => (a.to_bits(), c.network().map_or(32, |n| n.prefix_len())),
            IpAddr::V6(_) => (c.index, 0),
        };
        let network = self.key(LsType::NETWORK, id);
        out.push(Draft {
            at: At::Area(c.area),
            key: network,
            options: self.header_options(c.area),
            body: write_network(version, len, all, &routers),
        });
        let mut found: BTreeMap<Prefix, u8> = BTreeMap::new();
        for p in on_link.iter().flat_map(|l| &l.prefixes) {
            if p.options & (NOT_UNICAST | LOCAL_ADDRESS) == 0 && !is_link_local(p.prefix) {
                *found.entry(p.prefix).or_default() |= p.options;
            }
        }
        let found = found.into_iter().map(|(prefix, options)| PrefixInfo {
            prefix,
            options,
            metric: 0,
        });
        self.draft_prefixes(
            c.area,
            network,
            c.index << 8,
            &found.collect::<Vec<_>>(),
            out,
        );
    }

    /// The prefixes that are the router's own (RFC 5340 §4.4.3.9).
    fn draft_router_prefixes(&self, area: Ipv4Addr, out: &mut Vec<Draft>) {
        let of = self.key(LsType::ROUTER, 0);
        let here = self.interfaces.values().filter(|i| i.config.area == area);
        let all = here
            .filter(|i| !self.is_transit(i))
            .flat_map(|i| self.told_prefixes(i, 0))
            .chain(self.stubnets(area));
        let mut found: BTreeMap<Prefix, PrefixInfo> = BTreeMap::new();
        for p in all {
            let known = found.entry(p.prefix).or_insert(p);
            known.metric = known.metric.min(p.metric);
        }
        // §4.4.3.9: "If RTX has one or more virtual links configured through the area, it
        // includes one of its global scope IPv6 interface addresses".
        let mut kinds = self.interfaces.values().map(|i| i.config.kind);
        let is_through = |k| matches!(k, Kind::Virtual { transit, .. } if transit == area);
        if kinds.any(is_through)
            && let Some(address) = self.global_address(area)
        {
            let prefix = Prefix::host(address);
            let own = PrefixInfo {
                prefix,
                options: LOCAL_ADDRESS,
                metric: 0,
            };
            found.insert(prefix, own);
        }
        self.draft_prefixes(area, of, 0, &found.into_values().collect::<Vec<_>>(), out);
    }

    fn draft_prefixes(
        &self,
        area: Ipv4Addr,
        of: LsaKey,
        first: u32,
        prefixes: &[PrefixInfo],
        out: &mut Vec<Draft>,
    ) {
        if self.config.version == Version::V2 {
            return;
        }
        for (part, id) in prefixes.chunks(PREFIXES).zip(first..) {
            let body = IntraPrefixBody {
                of,
                prefixes: part.to_vec(),
            };
            out.push(Draft {
                at: At::Area(area),
                key: self.key(LsType::INTRA_PREFIX, id),
                options: 0,
                body: body.write(),
            });
        }
    }

    /// What `area` is told of the others (§12.4.3).
    fn draft_summaries(&mut self, area: Ipv4Addr, out: &mut Vec<Draft>) {
        let version = self.config.version;
        let Some(kind) = self.config.areas.get(&area).map(|a| a.kind) else {
            return;
        };
        let mut costs: BTreeMap<Prefix, u32> = BTreeMap::new();
        if kind.stub().is_none_or(|s| s.summaries) {
            costs = self.summaries(area);
        }
        // §12.4.3.1, and RFC 3101 §2.7 where nothing else goes in.
        let default = match kind {
            AreaKind::Stub(s) => Some(s.default_cost),
            AreaKind::Nssa(n) if !n.stub.summaries => Some(n.stub.default_cost),
            _ => None,
        };
        if let Some(cost) = default {
            costs.insert(default_prefix(self.config.afi), cost);
        }
        let options = self.header_options(area);
        let all: BTreeSet<Prefix> = costs.keys().copied().collect();
        for (prefix, cost) in costs {
            let id = match version {
                Version::V2 => id_v2(prefix, |p| all.contains(&p)),
                Version::V3 => self.numbers.of(LsType::SUMMARY, prefix),
            };
            out.push(Draft {
                at: At::Area(area),
                key: self.key(LsType::SUMMARY, id),
                options,
                body: write_summary(version, prefix, cost),
            });
        }
        if kind.takes_externals() {
            for (router, asbr) in &self.results.boundary {
                // §12.4.3: not into the area that the way to it is in.
                let through = |hop: &crate::table::Hop| {
                    let i = self.interfaces.get(&hop.interface);
                    i.is_some_and(|i| i.config.area == area)
                };
                let told = asbr.area == area
                    || asbr.inter && area == BACKBONE
                    || asbr.hops.iter().any(through)
                    || *router == self.config.router;
                if !told && asbr.cost < INFINITY {
                    out.push(Draft {
                        at: At::Area(area),
                        key: self.key(LsType::ASBR_SUMMARY, router.to_bits()),
                        options,
                        body: write_asbr(version, *router, asbr.options, asbr.cost),
                    });
                }
            }
        }
        // RFC 3101 §2.4: "NSSA border routers must originate an LSA for the default
        // destination into all their directly attached NSSAs", with the P-bit clear.
        // NOTE(interop): BIRD does so with `default nssa` alone.
        if let Some(n) = kind.nssa()
            && n.stub.summaries
            && let Some(default) = n.default
        {
            let body = ExternalBody {
                prefix: default_prefix(self.config.afi),
                options: 0,
                type_2: default.type_2,
                metric: default.metric,
                forward: None,
                tag: default.tag,
            };
            let id = match version {
                Version::V2 => 0,
                Version::V3 => self.numbers.of(LsType::NSSA, body.prefix),
            };
            out.push(Draft {
                at: At::Area(area),
                key: self.key(LsType::NSSA, id),
                options: 0,
                body: body.write(version),
            });
        }
    }

    /// Tell of a route from outside, or no longer.
    pub fn set_external(&mut self, prefix: Prefix, external: Option<External>, now: Instant) {
        let was_empty = self.externals.is_empty();
        let before = match external {
            Some(e) => self.externals.insert(prefix, e),
            None => self.externals.remove(&prefix),
        };
        if before == external {
            return;
        }
        self.externals_due.insert(prefix);
        self.originate_at.get_or_insert(now);
        // Bit E of our router-LSA.
        if was_empty != self.externals.is_empty() {
            self.changed(now);
        }
    }

    /// Do what [`Ospf::set_external`] left to do.
    pub fn settle(&mut self, now: Instant, out: &mut Vec<crate::Output>) {
        self.finish(now, out);
    }

    fn originate_externals(&mut self, now: Instant) {
        let nssa = self.interfaces.values().filter(|i| {
            let area = self.config.areas.get(&i.config.area);
            area.is_some_and(|a| a.kind.is_nssa())
        });
        // RFC 3101 §2.3: the forwarding address is "one of the router's active OSPF
        // interface addresses", a stub network's rather than a transit one's.
        let mut areas: BTreeMap<Ipv4Addr, (bool, Option<IpAddr>)> = BTreeMap::new();
        for i in nssa {
            let quiet = matches!(i.config.kind, Kind::Loopback | Kind::Passive);
            let address = i.config.addresses.first().map(|(a, _)| *a);
            let best = areas.entry(i.config.area).or_insert((quiet, address));
            if best.1.is_none() || quiet && !best.0 {
                *best = (quiet, address);
            }
        }
        let mut here = self.active_areas().into_iter();
        let basis = Basis {
            normal: here.any(|a| self.takes_externals(a)),
            nssa: areas
                .into_iter()
                .map(|(a, (_, address))| (a, address))
                .collect(),
            border: self.is_border(),
        };
        if basis != self.basis {
            self.basis = basis;
            self.externals_due.extend(self.externals.keys());
        }
        for prefix in std::mem::take(&mut self.externals_due) {
            for (place, draft) in self.external_drafts(prefix) {
                match draft {
                    Some(draft) => {
                        let (due, key) = (self.originate_at, (draft.at, draft.key));
                        self.say(&draft, false, now);
                        // Put off: look at it again then.
                        let ours = self.db(key.0).and_then(|db| db.get(&key.1));
                        if self.originate_at != due || ours.is_none_or(|e| e.leaving) {
                            self.externals_due.insert(prefix);
                        }
                    }
                    None if !self.own.contains(&place) => self.expire(place.0, place.1, now),
                    None => {}
                }
            }
        }
    }

    /// The LSAs about `prefix` from outside, and those that there might be though
    /// there should not.
    fn external_drafts(&mut self, prefix: Prefix) -> Vec<((At, LsaKey), Option<Draft>)> {
        let version = self.config.version;
        let external = self.externals.get(&prefix).copied();
        let basis = self.basis.clone();
        // §E has prefixes with one address share its numbers: which gets which
        // depends on who else is there, so all of them are looked at.
        let alike: Vec<Prefix> = match (version, prefix) {
            (Version::V2, Prefix::V4 { addr, .. }) => (0..=32)
                .filter_map(|len| Prefix::new(addr.into(), len))
                .filter(|p| p.addr() == prefix.addr())
                .collect(),
            _ => vec![prefix],
        };
        // RFC 4577 §4.2.8.1: "The DN bit MUST be set in the LSA."
        let (down, down_v2) = match self.config.role {
            Role::Plain => (0, 0),
            Role::ProviderEdge => (DOWN, DOWN_V2),
        };
        let mut out = Vec::new();
        let tells = self.config.manner == Manner::Rfc;
        let places = [(At::As, None, basis.normal)].into_iter().chain(
            (self.config.areas.iter())
                .filter(|(_, a)| a.kind.is_nssa())
                .map(|(area, _)| {
                    let there = basis.nssa.iter().find(|(a, _)| a == area);
                    (
                        At::Area(*area),
                        there.and_then(|(_, f)| *f),
                        there.is_some() && (tells || self.config.areas.len() == 1),
                    )
                }),
        );
        let places: Vec<_> = places.collect();
        for (at, forward, there) in places {
            let kind = if at == At::As {
                LsType::EXTERNAL
            } else {
                LsType::NSSA
            };
            let mut wanted: Vec<Draft> = Vec::new();
            for p in &alike {
                let Some(e) = self.externals.get(p).copied().filter(|_| there) else {
                    continue;
                };
                let id = match version {
                    Version::V2 => id_v2(*p, |q| self.externals.contains_key(&q)),
                    Version::V3 => self.numbers.of(kind, *p),
                };
                // RFC 3101 §2.4: a border router that tells of it in both does not
                // want it translated.
                let translate = kind == LsType::NSSA && forward.is_some() && !basis.border;
                let body = ExternalBody {
                    prefix: *p,
                    options: if translate { PROPAGATE } else { 0 } | down,
                    type_2: e.type_2,
                    metric: e.metric,
                    forward: match kind {
                        LsType::NSSA => e.forward.or(forward).filter(|_| translate),
                        _ => e.forward,
                    },
                    tag: e.tag,
                };
                let options = match (version, kind) {
                    (Version::V3, _) => 0,
                    (Version::V2, LsType::NSSA) => body.options & PROPAGATE | down_v2,
                    // The E-bit.
                    (Version::V2, _) => 2 | down_v2,
                };
                wanted.push(Draft {
                    at,
                    key: self.key(kind, id),
                    options,
                    body: body.write(version),
                });
            }
            let mut ids: Vec<u32> = match version {
                Version::V2 => alike.iter().flat_map(|p| [bits(*p), last(*p)]).collect(),
                Version::V3 => vec![self.numbers.of(kind, prefix)],
            };
            ids.sort_unstable();
            ids.dedup();
            for id in ids {
                let key = self.key(kind, id);
                let place = wanted.iter().position(|d| d.key == key);
                let draft = place.map(|i| wanted.swap_remove(i));
                let known = self.db(at).is_some_and(|db| db.get(&key).is_some());
                if draft.is_some() || known {
                    out.push(((at, key), draft));
                }
            }
        }
        if external.is_none() && version == Version::V3 {
            self.numbers.free(LsType::EXTERNAL, prefix);
            self.numbers.free(LsType::NSSA, prefix);
        }
        out
    }

    /// Which prefix an LSA of ours from outside is about.
    fn external_prefix(&self, at: At, key: LsaKey) -> Option<Prefix> {
        let version = self.config.version;
        if version == Version::V3 {
            return self.numbers.prefix(key);
        }
        let e = self.db(at)?.get(&key)?;
        let options = e.lsa.header(version).options;
        let body = ExternalBody::read(version, self.config.afi, (key.id, options), e.lsa.body());
        body.ok().map(|b| b.prefix)
    }
}

/// The prefixes that `i` has as a stub network, but for the first `skip`: whole
/// for an interface that packets go by, and of one address where the addresses are
/// our own (§12.4.1.1 to §12.4.1.3, RFC 5340 §4.4.3.9).
fn prefixes(i: &Interface, skip: usize) -> impl Iterator<Item = PrefixInfo> {
    // §12.4.1.4: of a Point-to-MultiPoint network only our own address is told of.
    let loopback =
        matches!(i.config.kind, Kind::Loopback | Kind::PointToMultipoint) || !i.config.has_link;
    (i.config.addresses.iter().skip(skip)).filter_map(move |(addr, len)| {
        // An address by itself is one of ours, and costs nothing to reach from here, whatever
        // its interface is (§12.4.1.4 of version 2, as of a loopback one).
        // NOTE(interop): as BIRD has it.
        let own = loopback || *len == Prefix::host(*addr).prefix_len();
        let prefix = if own {
            Prefix::host(*addr)
        } else {
            Prefix::new(*addr, *len)?
        };
        Some(PrefixInfo {
            prefix,
            options: if own { LOCAL_ADDRESS } else { 0 },
            metric: if own { 0 } else { i.config.cost },
        })
    })
}

fn is_link_local(p: Prefix) -> bool {
    matches!(p.addr(), IpAddr::V6(a) if a.is_unicast_link_local())
}

/// Everything.
pub(crate) fn default_prefix(afi: Afi) -> Prefix {
    match afi {
        Afi::Ipv4 => Prefix::V4 {
            addr: Ipv4Addr::UNSPECIFIED,
            len: 0,
        },
        _ => Prefix::V6 {
            addr: std::net::Ipv6Addr::UNSPECIFIED,
            len: 0,
        },
    }
}

fn bits(p: Prefix) -> u32 {
    match p {
        Prefix::V4 { addr, .. } => addr.to_bits(),
        _ => 0,
    }
}

/// The last address of `p`.
fn last(p: Prefix) -> u32 {
    bits(p) | !crate::body::mask(p.prefix_len().min(32))
}

/// The Link State ID of `prefix` in version 2: its address, or where a longer
/// prefix that we tell of too has the same, its last address, which are both
/// allowed (§12.1.4, §E).
fn id_v2(prefix: Prefix, told: impl Fn(Prefix) -> bool) -> u32 {
    let longer = (prefix.prefix_len() + 1..=32)
        .filter_map(|len| Prefix::new(prefix.addr(), len))
        .any(told);
    if longer { last(prefix) } else { bits(prefix) }
}
