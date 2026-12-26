//! What neighbors say: their updates, and what of them expires.
//!
//! Implements: RFC 2453 §3.8 and §3.9.2; RFC 2080 §2.3 and §2.4.2; RFC 2091 §6.1 and §6.2.

use std::net::IpAddr;
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;

use crate::Kind;
use crate::config::{InterfaceConfig, is_link_local};
use crate::engine::{Event, Output, Rip, millis};
use crate::packet::{self, AF_INET, Entry, EntryNg, Header};
use crate::send::len_by_class;
use crate::table::{Hop, Learned, NEVER, Route, State, Tick};

/// What an entry says of a destination.
struct Said {
    prefix: Prefix,
    /// With that of the interface; `None` if it is out of reach.
    metric: Option<u8>,
    tag: u16,
    next_hop: Option<IpAddr>,
}

/// Why an entry is ignored, and what it was of.
type Ignored = (Option<Prefix>, &'static str);

/// What there is of the next hop `a` on the interface of `c`: RFC 2453 §4.4, "If the received
/// Next Hop is not directly reachable, it should be treated as 0.0.0.0."
fn reachable(a: IpAddr, c: &InterfaceConfig) -> Option<IpAddr> {
    (!a.is_unspecified() && c.is_neighbor(a)).then_some(a)
}

/// The destination of `e`, its tag and its next hop, in a packet of `version`.
fn read(
    e: &Entry,
    version: u8,
    c: &InterfaceConfig,
) -> Result<(Prefix, u16, Option<IpAddr>), Ignored> {
    let mut len = e.prefix_len();
    let (mut tag, mut next_hop) = (e.tag, reachable(e.next_hop.into(), c));
    if version == 1 {
        let is_zero = e.tag == 0 && e.mask.is_unspecified() && e.next_hop.is_unspecified();
        if c.checks.zeros && !is_zero {
            // RFC 1058 §3.4.2: "Any entry that has [...] a nonzero value in one of the fields
            // that must be zero" is ignored.
            let prefix = Prefix::new(e.address.into(), 32);
            return Err((prefix, "RIPv1 reserved field is nonzero"));
        }
        (len, tag, next_hop) = (Some(len_by_class(e.address)), 0, None);
    }
    let prefix = len.and_then(|len| Prefix::new(e.address.into(), len));
    let prefix = prefix.ok_or((None, "invalid prefix length"))?;
    Ok((prefix, tag, next_hop))
}

impl Rip {
    /// Take an update from the neighbor with the number `id`.
    ///
    /// Time: O(e log n), e its entries, n the destinations.
    pub(crate) fn learn(
        &mut self,
        interface: u32,
        (header, entries): (Header, &[u8]),
        id: u32,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get_mut(&interface) else {
            return;
        };
        let timeout = millis(i.config.times.timeout);
        let version = i.config.version;
        let is_new = header.update.is_some_and(|u| u.flush);
        if is_new {
            i.is_asking = false;
        }
        let mut expires = self.tick_at(now) + timeout;
        if let Some(update) = header.update {
            self.acknowledge(interface, (version, update), now, out);
            if is_new {
                // RFC 2091 §6.1: "all routes learned from that next hop router should start
                // timing out".
                self.let_expire(id, expires);
            }
            // §3: "They MUST not time out in the normal course of events."
            expires = NEVER;
        }
        let Some(from) = self.neighbors.get(&id).map(|n| n.address) else {
            return;
        };
        for said in self.said(interface, header.version, entries) {
            match said {
                Ok(said) => {
                    let learned = said.metric.map(|metric| Learned {
                        neighbor: id,
                        next_hop: said.next_hop.filter(|a| *a != from).map(Box::new),
                        metric,
                        tag: said.tag,
                        expires,
                    });
                    if self.update(said.prefix, id, learned) {
                        out.push(Output::Route(said.prefix));
                    }
                }
                Err((prefix, why)) => out.push(Output::Event(Event::Ignored {
                    interface,
                    from,
                    prefix,
                    why,
                })),
            }
        }
    }

    /// What `entries` of a packet of `version` say, with the metric of the interface.
    fn said(&self, interface: u32, version: u8, entries: &[u8]) -> Vec<Result<Said, Ignored>> {
        let Some(c) = self.interfaces.get(&interface).map(|i| &i.config) else {
            return Vec::new();
        };
        let mut all = Vec::with_capacity(entries.len() / packet::ENTRY);
        let mut r = Reader::new(entries);
        match self.config.kind {
            Kind::Rip => {
                while let Ok(e) = Entry::read(&mut r) {
                    let fits = |(prefix, tag, next_hop)| {
                        let metric = self.metric_over(prefix, e.metric, c)?;
                        Ok(Said {
                            prefix,
                            metric,
                            tag,
                            next_hop,
                        })
                    };
                    // Those of other families are for others.
                    if e.family == AF_INET {
                        all.push(read(&e, version, c).and_then(fits));
                    }
                }
            }
            Kind::Ng => {
                let mut next_hop = None;
                while let Ok(e) = EntryNg::read(&mut r) {
                    let address = IpAddr::V6(e.address);
                    if e.metric == packet::NEXT_HOP {
                        // RFC 2080 §2.1.1: for all after it, "If the received next hop address is
                        // not a link-local address, it should be treated as 0:0:0:0:0:0:0:0".
                        next_hop = reachable(address, c).filter(|a| is_link_local(*a));
                        continue;
                    }
                    let prefix = Prefix::new(address, e.len);
                    let prefix = prefix.ok_or((None, "invalid prefix length"));
                    all.push(prefix.and_then(|prefix| {
                        Ok(Said {
                            prefix,
                            metric: self.metric_over(prefix, e.metric.into(), c)?,
                            tag: e.tag,
                            next_hop,
                        })
                    }));
                }
            }
        }
        all
    }

    /// `metric` with that of the interface; `None` for out of reach.
    ///
    /// RFC 2453 §3.9.2: "is the destination address valid", "is the metric valid"; and "If any
    /// check fails, ignore that entry and proceed to the next. Again, logging the error is
    /// probably a good idea."
    fn metric_over(
        &self,
        prefix: Prefix,
        metric: u32,
        c: &InterfaceConfig,
    ) -> Result<Option<u8>, Ignored> {
        let infinity = self.config.infinity;
        if prefix.is_bogus() {
            return Err((Some(prefix), "invalid prefix"));
        }
        // NOTE(interop): the RFC has 1 as the least. BIRD takes 0, and its filters may set it.
        let metric = u8::try_from(metric).ok().filter(|m| *m <= infinity);
        let metric = metric.ok_or((Some(prefix), "invalid metric"))?;
        Ok(metric.checked_add(c.metric).filter(|m| *m < infinity))
    }

    /// Have the neighbor `id` say `new` of `prefix`, or nothing any more. Whether that changes
    /// something.
    ///
    /// NOTE(interop): of routes that are farther than another none is kept, as in BIRD; RFC 2453
    /// §3.9.2 keeps the one that is used alone. Over demand circuits RFC 2091 §3.2 has "all
    /// alternative routes SHOULD be retained".
    fn update(&mut self, prefix: Prefix, id: u32, new: Option<Learned>) -> bool {
        let Some(new) = new else {
            let Some(d) = self.table.get_mut(&prefix) else {
                return false;
            };
            let Some(at) = d.learned.iter().position(|l| l.neighbor == id) else {
                return false;
            };
            d.change(|all| all.remove(at));
            self.count(id, -1);
            return true;
        };
        let d = self.table.entry(prefix).or_default();
        let nearest = d.learned.first().map(|l| l.metric);
        let at = d.learned.iter().position(|l| l.neighbor == id);
        if let Some(l) = at.and_then(|at| d.learned.get_mut(at))
            && l.is_same(&new)
        {
            l.expires = new.expires;
            return false;
        }
        let mut gone = Vec::new();
        let (expires, metric) = (new.expires, new.metric);
        let changed = d.change(|all| {
            if nearest.is_some_and(|n| metric < n) {
                gone.extend(all.drain(..).map(|l| l.neighbor));
                all.push(new);
                return true;
            }
            let had = at.map(|at| all.remove(at).neighbor);
            gone.extend(had);
            if all.first().is_none_or(|l| l.metric == metric) {
                all.insert(at.unwrap_or(all.len()), new);
                return true;
            }
            had.is_some()
        });
        let is_in = self.table[&prefix].learned.iter().any(|l| l.neighbor == id);
        for g in gone {
            self.count(g, -1);
        }
        if is_in {
            self.count(id, 1);
            self.due(expires);
        }
        changed
    }

    /// The neighbor `id` has so many more routes.
    fn count(&mut self, id: u32, more: i32) {
        if let Some(n) = self.neighbors.get_mut(&id) {
            n.routes = n.routes.saturating_add_signed(more);
        }
    }

    /// Have the routes of the neighbor `id` that have no end of their own expire at `at`.
    fn let_expire(&mut self, id: u32, at: Tick) {
        for d in self.table.values_mut() {
            let its = d.learned.iter_mut().filter(|l| l.neighbor == id);
            its.for_each(|l| l.expires = l.expires.min(at));
        }
        self.due(at);
    }

    /// Take out what has expired (RFC 2453 §3.8), and find when something does next.
    ///
    /// Time: O(n), n the destinations.
    pub(crate) fn sweep(&mut self, now: Instant, out: &mut Vec<Output>) {
        let tick = self.tick_at(now);
        let garbage = self.garbage();
        // RFC 2091 §6.2: deleted "PROVIDING its unreachability has been successfully propagated
        // to all WAN destinations".
        let is_telling = self.is_telling();
        let mut next = NEVER;
        let mut counts: Vec<u32> = Vec::new();
        let neighbors = &self.neighbors;
        self.table.retain(|prefix, d| {
            let is_over = |l: &Learned| l.expires <= tick || !neighbors.contains_key(&l.neighbor);
            if d.learned.iter().any(is_over) {
                let over = d.learned.iter().filter(|l| is_over(l));
                counts.extend(over.map(|l| l.neighbor));
                d.change(|all| all.retain(|l| !is_over(l)));
                out.push(Output::Route(*prefix));
            }
            next = d.learned.iter().map(|l| l.expires).fold(next, Tick::min);
            if d.told.state == State::Gone {
                let at = d.told.changed + garbage;
                if at > tick {
                    next = next.min(at);
                } else if is_telling {
                    next = next.min(tick + 1000);
                } else {
                    d.told = crate::table::Outgoing::default();
                }
            }
            d.told.state != State::Unsaid || !d.learned.is_empty()
        });
        for id in counts {
            self.count(id, -1);
        }
        self.sweep_at = next;
        // RFC 2091 §3: nobody is heard over a demand circuit while nothing changes.
        let times = |index: u32| {
            let c = &self.interfaces.get(&index)?.config;
            (!c.demand).then_some(c.times.timeout)
        };
        let mut gone = Vec::new();
        for n in self.neighbors.values() {
            let Some(timeout) = times(n.interface) else {
                continue;
            };
            let at = self.tick_at(n.seen) + millis(timeout);
            if at <= tick {
                gone.push((n.interface, n.address));
            } else {
                next = next.min(at);
            }
        }
        self.due(next);
        for (interface, address) in gone {
            self.neighbor_lost(interface, address, now, out);
        }
    }

    /// What the neighbors say of `prefix`.
    ///
    /// Time: O(log n + k), n the destinations, k the neighbors that say something.
    #[must_use]
    pub fn route(&self, prefix: &Prefix) -> Option<Route> {
        let d = self.table.get(prefix)?;
        let valid = |l: &&Learned| self.neighbors.contains_key(&l.neighbor);
        let all = d.learned.iter().filter(valid);
        let all: Vec<&Learned> = all.take(self.config.most_hops.max(1)).collect();
        let first = all.first()?;
        let hop = |l: &&Learned| {
            let n = self.neighbors.get(&l.neighbor)?;
            let weight = self.interfaces.get(&n.interface)?.config.weight;
            Some(Hop {
                gateway: l.next_hop.as_ref().map_or(n.address, |a| **a),
                interface: n.interface,
                weight,
            })
        };
        let mut hops: Vec<Hop> = all.iter().filter_map(hop).collect();
        hops.sort_unstable_by_key(|h| (std::cmp::Reverse(h.weight), h.gateway, h.interface));
        let from = self.neighbors.get(&first.neighbor).map(|n| n.address);
        Some(Route {
            metric: first.metric,
            // NOTE(interop): RFC 2453 §4.2 has it "preserved"; of several next hops with
            // different ones there is none, as with BIRD.
            tag: if all.iter().all(|l| l.tag == first.tag) {
                first.tag
            } else {
                0
            },
            from: from.filter(|_| self.config.most_hops == 0),
            hops,
        })
    }

    /// The destinations that neighbors have said something of.
    pub fn prefixes(&self) -> impl Iterator<Item = Prefix> {
        let known = self.table.iter().filter(|(_, d)| !d.learned.is_empty());
        known.map(|(p, _)| *p)
    }
}
