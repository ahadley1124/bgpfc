//! What is sent: requests, updates, and over demand circuits what sees to it that they arrive.
//!
//! Implements: RFC 2453 §3.9.1, §3.10 and §4.6; RFC 2080 §2.4.1, §2.5 and §2.6; RFC 2091 §4.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Bound;
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;

use crate::Kind;
use crate::auth::Auth;
use crate::config::{Config, Horizon, InterfaceConfig, Talk, is_link_local};
use crate::engine::{Drop, Output, Rip, millis};
use crate::packet::{self, AF_INET, ENTRY, Entry, EntryNg, Header, Update};
use crate::table::{Destination, State, Tick};

/// An update over a demand circuit, of which there is one packet on its way at a time (RFC 2091
/// §3.5).
#[derive(Clone, Debug)]
pub(crate) struct Session {
    /// The destinations that it is of, in order; all of them for `None`.
    list: Option<Vec<Prefix>>,
    /// The last of them that was acknowledged.
    done: Option<Prefix>,
    /// The next packet has the other side forget what it had (RFC 2091 §4.2).
    flush: bool,
    /// A packet is on its way.
    sent: Option<Sent>,
}

/// A packet, by its last destination, if it has any.
#[derive(Clone, Copy, Debug)]
struct Sent(Option<Prefix>);

impl Session {
    pub(crate) fn is_pending(&self) -> bool {
        self.sent.is_some()
    }
}

/// The length that the prefix at `a` has by its class, or that of a host for one with anything
/// after it.
///
/// NOTE(interop): as BIRD. RFC 1058 §3.2 has a router use the mask of an interface on the same
/// network as well, for subnets of it.
pub(crate) fn len_by_class(a: Ipv4Addr) -> u8 {
    let len = match a.octets()[0] {
        _ if a.is_unspecified() => 0,
        0..128 => 8,
        128..192 => 16,
        _ => 24,
    };
    let rest = a.to_bits() & u32::MAX.checked_shr(len).unwrap_or(0);
    if rest == 0 {
        u8::try_from(len).unwrap_or(32)
    } else {
        32
    }
}

/// What a neighbor is told of a destination.
#[derive(Clone, Copy, Debug)]
struct Listed {
    prefix: Prefix,
    tag: u16,
    metric: u8,
    next_hop: Option<IpAddr>,
}

/// The destinations after `done` among those of `list`.
fn after<'a>(
    table: &'a BTreeMap<Prefix, Destination>,
    list: Option<&'a [Prefix]>,
    done: Option<Prefix>,
) -> Box<dyn Iterator<Item = (Prefix, &'a Destination)> + 'a> {
    let from = done.map_or(Bound::Unbounded, Bound::Excluded);
    match list {
        None => Box::new(table.range((from, Bound::Unbounded)).map(|(p, d)| (*p, d))),
        Some(list) => {
            let start = done.map_or(0, |done| list.partition_point(|p| *p <= done));
            let rest = list[start..].iter();
            Box::new(rest.filter_map(|p| Some((*p, table.get(p)?))))
        }
    }
}

/// What makes the packets for an interface.
struct Writer<'a> {
    config: &'a Config,
    interface: &'a InterfaceConfig,
    now: Tick,
}

impl Writer<'_> {
    /// What the neighbors are told of `d`, if anything.
    fn listed(&self, prefix: Prefix, d: &Destination) -> Option<Listed> {
        let (d, c) = (&d.told, self.interface);
        match d.state {
            State::Unsaid => return None,
            // RFC 2453 §3.8: "Until the garbage-collection timer expires, the route is included
            // in all updates"; over a demand circuit until the other side has heard it (RFC 2091
            // §6.2).
            State::Gone if !c.demand && d.changed + millis(c.times.garbage) <= self.now => {
                return None;
            }
            State::Gone | State::Valid => {}
        }
        let is_there = d.interface == Some(c.index);
        // RFC 2091 §5.3: "Next Hop MUST be zero".
        let next_hop = d.next_hop.as_ref().filter(|_| !c.demand);
        // RFC 2080 §2.1.1: "An address specified as a next hop must be a link-local address."
        let may_be = |a: &IpAddr| a.is_ipv4() || is_link_local(*a);
        let next_hop = next_hop.filter(|_| is_there).map(|a| **a).filter(may_be);
        let mut listed = Listed {
            prefix,
            tag: d.tag,
            metric: d.metric,
            next_hop,
        };
        // RFC 2453 §3.4.3; RFC 2091 §3.3: "Split Horizon with Poisoned Reverse MUST be used".
        let horizon = if c.demand { Horizon::Poison } else { c.horizon };
        if d.from == Some(c.index) {
            match horizon {
                Horizon::Open => {}
                Horizon::Split => return None,
                Horizon::Poison => {
                    (listed.metric, listed.next_hop) = (self.config.infinity, None);
                }
            }
        }
        if self.config.kind == Kind::Rip && c.version == 1 {
            // RFC 1058 has no mask: what would be taken for something else is left out.
            // RFC 2453 §4.3 2) and 3).
            let Prefix::V4 { addr, len } = prefix else {
                return None;
            };
            if len_by_class(addr) != len {
                return None;
            }
            (listed.tag, listed.next_hop) = (0, None);
        }
        Some(listed)
    }

    /// The next packet with some of `all`, and the last of these; `None` if there are none.
    fn page<'d>(
        &self,
        header: Header,
        all: &mut std::iter::Peekable<impl Iterator<Item = (Prefix, &'d Destination)>>,
    ) -> Option<(Vec<u8>, Prefix)> {
        let c = self.interface;
        let mut packet = Vec::with_capacity(c.room);
        header.write(&mut packet);
        packet.resize(header.size() + c.auth.head(), 0);
        let most = c.room.saturating_sub(c.auth.tail());
        // The next hop of `RIPng` is an entry before.
        let largest = if self.config.kind == Kind::Ng { 2 } else { 1 } * ENTRY;
        let (mut last, mut next_hop) = (None, None);
        while let Some((prefix, d)) = all.peek() {
            let Some(listed) = self.listed(*prefix, d) else {
                all.next();
                continue;
            };
            // One at least, however little room there is.
            if packet.len() + largest > most && last.is_some() {
                break;
            }
            self.put(&listed, &mut next_hop, &mut packet);
            last = Some(*prefix);
            all.next();
        }
        last.map(|last| (packet, last))
    }

    /// Append what `listed` says; `next_hop` is the one that the entries before have.
    fn put(&self, listed: &Listed, next_hop: &mut Option<IpAddr>, packet: &mut Vec<u8>) {
        match listed.prefix {
            Prefix::V4 { addr, len } => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                let mask = if self.interface.version == 1 { 0 } else { mask };
                let to = match listed.next_hop {
                    Some(IpAddr::V4(a)) => a,
                    _ => Ipv4Addr::UNSPECIFIED,
                };
                Entry {
                    family: AF_INET,
                    tag: listed.tag,
                    address: addr,
                    mask: mask.into(),
                    next_hop: to,
                    metric: listed.metric.into(),
                }
                .write(packet);
            }
            Prefix::V6 { addr, len } => {
                if listed.next_hop != *next_hop {
                    *next_hop = listed.next_hop;
                    let address = match listed.next_hop {
                        Some(IpAddr::V6(a)) => a,
                        _ => Ipv6Addr::UNSPECIFIED,
                    };
                    EntryNg {
                        address,
                        tag: 0,
                        len: 0,
                        metric: packet::NEXT_HOP,
                    }
                    .write(packet);
                }
                EntryNg {
                    address: addr,
                    tag: listed.tag,
                    len,
                    metric: listed.metric,
                }
                .write(packet);
            }
            Prefix::Object(_) => {}
        }
    }
}

impl Rip {
    /// The numbers of signed packets go on: those of one update have the same, so that it does
    /// not matter in which order they arrive (RFC 4822 §2.2: "non-decreasing").
    fn number_anew(&mut self, index: u32, now: Tick) {
        let wall = u32::try_from(self.wall_at(now)).unwrap_or(u32::MAX);
        if let Some(i) = self.interfaces.get_mut(&index)
            && matches!(i.config.auth, Auth::Digest(_))
        {
            let next = i.signed.map_or(0, |n| n.saturating_add(1));
            i.signed = Some(next.max(wall));
        }
    }

    /// Sign `packet` and send it.
    fn put_out(
        &mut self,
        index: u32,
        (mut packet, at): (Vec<u8>, usize),
        to: SocketAddr,
        now: Tick,
        out: &mut Vec<Output>,
    ) {
        let wall = self.wall_at(now);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        // RFC 4822 §2.3.2: "A router that has forgotten its current sequence number [...] MUST
        // send its first packet with a sequence number of zero."
        let number = i.signed.filter(|_| i.has_signed).unwrap_or(0);
        i.config.auth.sign(&mut packet, at, number, wall);
        i.has_signed = true;
        out.push(Output::Send {
            interface: index,
            to,
            packet,
        });
    }

    /// Ask everybody on an interface for everything (RFC 2453 §3.9.1).
    pub(crate) fn send_request(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let now = self.tick_at(now);
        let (kind, infinity) = (self.config.kind, self.config.infinity);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let demand = i.config.demand;
        if demand {
            // RFC 2091 §4.1: "retransmitted at periodic intervals [...] until an Update Response
            // message is received with the Flush flag set."
            i.is_asking = true;
            i.again_at = i.again_at.min(now + millis(i.config.times.retransmit));
        }
        let header = Header {
            command: if demand {
                packet::UPDATE_REQUEST
            } else {
                packet::REQUEST
            },
            version: i.config.version,
            update: demand.then(Update::default),
        };
        let to = i.config.to;
        let mut packet = Vec::new();
        header.write(&mut packet);
        packet.resize(header.size() + i.config.auth.head(), 0);
        match kind {
            Kind::Rip => Entry {
                family: 0,
                tag: 0,
                address: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric: infinity.into(),
            }
            .write(&mut packet),
            Kind::Ng => EntryNg {
                address: Ipv6Addr::UNSPECIFIED,
                tag: 0,
                len: 0,
                metric: infinity,
            }
            .write(&mut packet),
        }
        self.number_anew(index, now);
        self.put_out(index, (packet, header.size()), to, now, out);
    }

    /// Tell everybody on an interface everything, or what changed since a time.
    pub(crate) fn send_table(
        &mut self,
        index: u32,
        since: Option<Tick>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        if let Some(to) = self.interfaces.get(&index).map(|i| i.config.to) {
            self.send_table_to(index, to, since, now, out);
        }
    }

    /// The same for `to`.
    ///
    /// Time: O(n), n what is told, each found in O(log m) of the m destinations.
    fn send_table_to(
        &mut self,
        index: u32,
        to: SocketAddr,
        since: Option<Tick>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let tick = self.tick_at(now);
        let list = since.map(|since| {
            let from = self.recent.partition_point(|(at, _)| *at < since);
            let mut list: Vec<Prefix> = self.recent.range(from..).map(|(_, p)| *p).collect();
            list.sort_unstable();
            list.dedup();
            list
        });
        self.number_anew(index, tick);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        i.last_to = to;
        if i.config.demand {
            i.session = Some(Session {
                flush: list.is_none(),
                list,
                done: None,
                sent: None,
            });
            self.send_next(index, now, out);
            return;
        }
        let header = Header {
            command: packet::RESPONSE,
            version: i.config.version,
            update: None,
        };
        let writer = Writer {
            config: &self.config,
            interface: &i.config,
            now: tick,
        };
        let mut all = after(&self.table, list.as_deref(), None).peekable();
        let pages = std::iter::from_fn(|| writer.page(header, &mut all));
        let pages: Vec<Vec<u8>> = pages.map(|p| p.0).collect();
        drop(all);
        for page in pages {
            self.put_out(index, (page, header.size()), to, tick, out);
        }
    }

    /// Send the next packet of an update over a demand circuit, or be done with it.
    fn send_next(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let tick = self.tick_at(now);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let Some(session) = &mut i.session else {
            return;
        };
        let header = Header {
            command: packet::UPDATE_RESPONSE,
            version: i.config.version,
            update: Some(Update {
                flush: session.flush,
                sequence: i.sequence,
            }),
        };
        let writer = Writer {
            config: &self.config,
            interface: &i.config,
            now: tick,
        };
        let mut all = after(&self.table, session.list.as_deref(), session.done).peekable();
        let (page, last) = match writer.page(header, &mut all) {
            Some((page, last)) => (page, Some(last)),
            // RFC 2091 §4.2: "An Update Response packet with the Flush flag set MUST be sent",
            // whether there are routes or not.
            None if session.flush => {
                let mut page = Vec::new();
                header.write(&mut page);
                page.resize(header.size() + i.config.auth.head(), 0);
                (page, session.done)
            }
            None => {
                drop(all);
                i.session = None;
                return;
            }
        };
        drop(all);
        session.sent = Some(Sent(last));
        i.again_at = (i.again_at).min(tick + millis(i.config.times.retransmit));
        let to = i.last_to;
        self.put_out(index, (page, header.size()), to, tick, out);
    }

    /// An update was acknowledged (RFC 2091 §4.3).
    pub(crate) fn acknowledged(
        &mut self,
        index: u32,
        sequence: u16,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return Ok(());
        };
        let (number, is_asking) = (i.sequence, i.is_asking);
        let session = i.session.as_mut().filter(|_| sequence == number);
        let sent = session.and_then(|s| Some((s.sent.take()?, s)));
        let (Sent(done), session) = sent.ok_or(Drop::Acknowledgment(sequence))?;
        (session.done, session.flush) = (done, false);
        i.sequence = number.wrapping_add(1);
        if !is_asking {
            i.again_at = Tick::MAX;
        }
        self.send_next(index, now, out);
        Ok(())
    }

    /// Send again what was not acknowledged (RFC 2091 §6.3), as the table is now (§3.5: "the
    /// packet MUST be re-created from the database").
    pub(crate) fn send_again(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        if i.is_asking {
            self.send_request(index, now, out);
        }
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let was_sent = i.session.as_mut().and_then(|s| s.sent.take());
        if was_sent.is_some() {
            // It may have other routes, so that it has another number, as with BIRD.
            i.sequence = i.sequence.wrapping_add(1);
            self.send_next(index, now, out);
        }
    }

    /// Have the other end of a demand circuit let time out what we told it, as we go.
    pub(crate) fn send_flush(
        &mut self,
        index: u32,
        config: &InterfaceConfig,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let header = Header {
            command: packet::UPDATE_RESPONSE,
            version: config.version,
            update: Some(Update {
                flush: true,
                sequence: i.sequence,
            }),
        };
        i.sequence = i.sequence.wrapping_add(1);
        self.send_header(index, header, now, out);
    }

    /// Say that an update has arrived (RFC 2091 §4.3).
    pub(crate) fn acknowledge(
        &mut self,
        index: u32,
        (version, update): (u8, Update),
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let header = Header {
            command: packet::UPDATE_ACKNOWLEDGE,
            version,
            update: Some(update),
        };
        self.send_header(index, header, now, out);
    }

    /// Send a packet without entries.
    fn send_header(&mut self, index: u32, header: Header, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let to = i.last_to;
        let mut packet = Vec::new();
        header.write(&mut packet);
        packet.resize(header.size() + i.config.auth.head(), 0);
        let now = self.tick_at(now);
        self.put_out(index, (packet, header.size()), to, now, out);
    }

    /// Answer a request (RFC 2453 §3.9.1, RFC 2080 §2.4.1).
    pub(crate) fn answer(
        &mut self,
        index: u32,
        (header, entries): (Header, &[u8]),
        from: SocketAddr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        if i.config.talk == Talk::Listens {
            return;
        }
        if self.is_for_everything(entries) {
            // One update at a time.
            if i.session.is_none() {
                self.send_table_to(index, from, None, now, out);
            }
            return;
        }
        if header.command != packet::REQUEST || entries.is_empty() {
            return;
        }
        // NOTE(interop): BIRD answers no such request. RFC 2453 §3.9.1: "For each entry, look up
        // the destination in the router's routing database and, if there is a route, put that
        // route's metric in the metric field of the RTE", else infinity, and "no Split Horizon
        // processing is done".
        let answer = Header {
            command: packet::RESPONSE,
            ..header
        };
        let head = i.config.auth.head();
        let mut packet = Vec::with_capacity(answer.size() + head + entries.len());
        answer.write(&mut packet);
        packet.resize(answer.size() + head, 0);
        let mut r = Reader::new(entries);
        while !r.is_empty() {
            if self.config.kind == Kind::Rip {
                let Ok(mut e) = Entry::read(&mut r) else {
                    break;
                };
                let len = match e.prefix_len() {
                    Some(0) => Some(len_by_class(e.address)),
                    len => len,
                };
                let prefix = len.and_then(|len| Prefix::new(e.address.into(), len));
                e.metric = self.metric(prefix.filter(|_| e.family == AF_INET)).into();
                e.write(&mut packet);
            } else {
                let Ok(mut e) = EntryNg::read(&mut r) else {
                    break;
                };
                e.metric = self.metric(Prefix::new(e.address.into(), e.len));
                e.write(&mut packet);
            }
        }
        let tick = self.tick_at(now);
        self.number_anew(index, tick);
        self.put_out(index, (packet, answer.size()), from, tick, out);
    }

    /// Whether `entries` are the one that asks for all routes: "address family identifier of
    /// zero and a metric of infinity", and for IPv6 "a destination prefix of zero, a prefix length
    /// of zero, and a metric of infinity".
    fn is_for_everything(&self, entries: &[u8]) -> bool {
        if entries.len() != ENTRY {
            return false;
        }
        let mut r = Reader::new(entries);
        match self.config.kind {
            Kind::Rip => Entry::read(&mut r)
                .is_ok_and(|e| e.family == 0 && e.metric == self.config.infinity.into()),
            Kind::Ng => EntryNg::read(&mut r).is_ok_and(|e| {
                e.address.is_unspecified() && e.len == 0 && e.metric == self.config.infinity
            }),
        }
    }

    /// How far `prefix` is.
    fn metric(&self, prefix: Option<Prefix>) -> u8 {
        let d = prefix.and_then(|p| self.table.get(&p)).map(|d| &d.told);
        let d = d.filter(|d| d.state == State::Valid);
        d.map_or(self.config.infinity, |d| d.metric)
    }

    /// Whether some neighbor over a demand circuit has not heard everything yet.
    pub(crate) fn is_telling(&self) -> bool {
        let mut heard = self.neighbors.values();
        heard.any(|n| {
            let i = self.interfaces.get(&n.interface);
            i.is_some_and(|i| i.config.demand && (i.session.is_some() || i.wanted.is_some()))
        })
    }
}
