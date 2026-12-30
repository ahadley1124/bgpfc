//! Passing LSAs on until every router has them, and letting go of the old ones.
//!
//! Implements: RFC 2328 §13 (flooding), §14 (aging); RFC 5340 §4.5.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::config::{Config, Kind};
use crate::engine::{At, Ospf, Output};
use crate::exchange::takes_opaque;
use crate::interface::{Interface, InterfaceState, neighbor_identity};
use crate::lsa::{HEADER, LAST_SEQUENCE, LsType, Lsa, LsaHeader, LsaKey, MAX_AGE, REFRESH};
use crate::neighbor::{Neighbor, State};
use crate::packet::Body;

/// `MinLSArrival` (§B), in seconds.
pub(crate) const MIN_ARRIVAL: u32 = 1;
/// How long an acknowledgment waits for others to go with (§13.5: "short" and
/// "less than `RxmtInterval`").
const ACK_DELAY: Duration = Duration::from_millis(500);
/// Octets that go out of an interface at once, and the pause after them, so that
/// no queue on the way overflows.
const BURST: usize = 96 * 1024;
const PAUSE: Duration = Duration::from_millis(10);
/// The least time between two looks at all ages, in seconds.
const SWEEP: u32 = 5;

/// How to say that an LSA came (§13.5, Table 19).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ack {
    No,
    Later,
    Now,
}

impl Ospf {
    /// An Update came from `router` (§13).
    pub(crate) fn updated(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        lsas: Vec<Lsa>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let version = self.config.version;
        let state = |s: &Ospf| {
            let i = s.interfaces.get(&index)?;
            i.neighbors.get(&router).map(|n| n.state)
        };
        let mut at_once = Vec::new();
        let mut own = BTreeSet::new();
        for lsa in lsas {
            // §13: "If the neighbor is in a lesser state than Exchange, the packet
            // should be dropped"; and it may fall back for one of them.
            if state(self).is_none_or(|s| s < State::Exchange) {
                self.answer_own(own, now);
                return;
            }
            let header = lsa.header(version);
            // Step 1.
            if !lsa.is_intact() {
                continue;
            }
            match self.take_lsa((index, router), (lsa, header), &mut own, now, out) {
                Ack::No => {}
                Ack::Now => at_once.push(header),
                Ack::Later => {
                    if let Some(i) = self.interfaces.get_mut(&index) {
                        i.acks.push(header);
                        i.ack_at.get_or_insert(now + ACK_DELAY);
                    }
                }
            }
        }
        self.answer_own(own, now);
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        if let Some(n) = i.neighbors.get(&router).filter(|_| !at_once.is_empty()) {
            let to = self.address(i, n);
            for part in at_once.chunks((self.room(i) / HEADER).max(1)) {
                self.send(index, to, &Body::Ack(part.to_vec()), now, out);
            }
        }
        self.ask(index, router, now, out);
    }

    /// Steps 2 to 8 of §13 for one LSA. One of ours that is to be answered joins `own`.
    fn take_lsa(
        &mut self,
        (index, router): (u32, Ipv4Addr),
        (lsa, header): (Lsa, LsaHeader),
        own: &mut BTreeSet<(At, LsaKey)>,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Ack {
        let version = self.config.version;
        let seconds = self.seconds(now);
        let Some(i) = self.interfaces.get(&index) else {
            return Ack::No;
        };
        let key = header.key;
        // Steps 2 and 3.
        let Some(at) = self
            .place(key.kind, i)
            .filter(|_| self.is_acceptable(key.kind, i))
        else {
            return Ack::No;
        };
        let from_designated = (i.neighbors.get(&router))
            .is_some_and(|n| neighbor_identity(version, n) == i.designated);
        let is_backup = i.state == InterfaceState::Backup;
        let ours = self.db(at).and_then(|db| db.get(&key));
        // Step 4.
        if header.is_max_age() && ours.is_none() && !self.is_exchanging() {
            return Ack::Now;
        }
        let current = ours.map(|e| (e.header(version, seconds), e.arrived));
        let order = current.map_or(Ordering::Greater, |(c, _)| header.recency(&c));
        if order.is_gt() {
            // Step 5. An LSA of ours did not come by flooding.
            let is_own = self.is_own(key);
            if current.is_some_and(|(_, at)| seconds < at + MIN_ARRIVAL) && !is_own {
                return Ack::No;
            }
            let grace = key.is_grace().then(|| lsa.clone());
            if self.install(at, lsa, now) {
                self.disturb(at, key, Some((index, router)), now);
            }
            let back = self.flood(at, key, &header, Some((index, router)), now);
            if is_own {
                own.insert((at, key));
            } else if let Some(lsa) = grace {
                self.asked_for_help(index, &lsa, now, out);
            }
            return match (back, is_backup, from_designated) {
                (true, ..) | (_, true, false) => Ack::No,
                _ => Ack::Later,
            };
        }
        let Some(n) = self.neighbor_of(index, router) else {
            return Ack::No;
        };
        // Step 6: "an error has occurred in the Database Exchange process".
        if n.wanted.contains_key(&key) {
            self.start_exchange(index, router, "bad ls request", now, out);
            return Ack::No;
        }
        if order.is_eq() {
            // Step 7.
            let implied = n.unacknowledged.remove(&key).is_some();
            if implied {
                self.let_go.insert((at, key));
            }
            return match (implied, is_backup && from_designated) {
                (true, true) => Ack::Later,
                (true, false) => Ack::No,
                (false, _) => Ack::Now,
            };
        }
        // Step 8: ours is newer, so tell the neighbor. That it is not told of the
        // same more than once a second is left to its own patience.
        let Some((c, _)) = current else {
            return Ack::No;
        };
        if c.is_max_age() && c.sequence == LAST_SEQUENCE {
            return Ack::No;
        }
        let Some(i) = self.interfaces.get(&index) else {
            return Ack::No;
        };
        if let (Some(lsa), Some(n)) = (self.aged(at, &key, i, seconds), i.neighbors.get(&router)) {
            let to = self.address(i, n);
            self.send_lsas(index, to, [lsa], now, out);
        }
        Ack::No
    }

    fn neighbor_of(&mut self, index: u32, router: Ipv4Addr) -> Option<&mut Neighbor> {
        self.interfaces.get_mut(&index)?.neighbors.get_mut(&router)
    }

    fn is_exchanging(&self) -> bool {
        self.interfaces.values().any(Interface::is_exchanging)
    }

    /// Whether an LSA is one of ours (§13.4). The network-LSAs of version 2 that a
    /// router with our address originated before its Router ID changed are too.
    pub(crate) fn is_own(&self, key: LsaKey) -> bool {
        let v2 = self.config.version == crate::Version::V2;
        let address = std::net::IpAddr::V4(key.id.into());
        key.router == self.config.router
            || v2
                && key.kind == LsType::NETWORK
                && self.interfaces.values().any(|i| i.config.source == address)
    }

    /// Put an LSA into its database, in place of what every neighbor was still to
    /// acknowledge (§13 step 5 c, §13.2); whether it says something new.
    pub(crate) fn install(&mut self, at: At, lsa: Lsa, now: Instant) -> bool {
        let version = self.config.version;
        let seconds = self.seconds(now);
        let header = lsa.header(version);
        // An area's router-LSA has the key of another area's.
        let config = &self.config;
        let there = self.interfaces.values_mut();
        let there = there.filter(|i| is_in_scope(config, at, i));
        for n in there.flat_map(|i| i.neighbors.values_mut()) {
            n.unacknowledged.remove(&header.key);
        }
        let own = self.is_own(header.key);
        let Some(db) = self.db_mut(at) else {
            return false;
        };
        let changed = db.install(version, lsa, seconds);
        if let Some(e) = db.get(&header.key) {
            let due = if e.leaving {
                None
            } else {
                Some(e.when(if own { REFRESH } else { MAX_AGE }).max(seconds + 1))
            };
            if let Some(due) = due {
                self.sweep_at = Some(self.sweep_at.map_or(due, |at| at.min(due)));
            }
        }
        if header.is_max_age() {
            self.leaving.insert((at, header.key));
            self.let_go.insert((at, header.key));
        } else {
            self.leaving.remove(&(at, header.key));
        }
        if changed {
            self.spf.request(now);
            // What a router has on a link is told on by its Designated Router.
            let leads = |link| {
                let i = self.interfaces.get(&link);
                i.is_some_and(|i| i.state == InterfaceState::Designated)
            };
            if matches!(at, At::Link(link) if leads(link)) {
                self.originate_at = Some(now);
            }
        }
        changed
    }

    /// Have an LSA go to every neighbor that is to have it, but for `from`, who
    /// sent it (§13.3); whether it goes back out where it came in.
    pub(crate) fn flood(
        &mut self,
        at: At,
        key: LsaKey,
        header: &LsaHeader,
        from: Option<(u32, Ipv4Addr)>,
        now: Instant,
    ) -> bool {
        let version = self.config.version;
        let (mut back, mut told) = (false, false);
        for (index, i) in &mut self.interfaces {
            if !is_in_scope(&self.config, at, i) {
                continue;
            }
            let again = now + Duration::from_secs(i.config.retransmit.into());
            let sender = from
                .filter(|(link, _)| link == index)
                .map(|(_, router)| router);
            let mut added = false;
            for n in i
                .neighbors
                .values_mut()
                .filter(|n| n.state >= State::Exchange)
            {
                // Step 1 b: what it told us of is no older than what it has.
                if let Some(theirs) = n.wanted.get(&key) {
                    match header.recency(theirs) {
                        Ordering::Less => continue,
                        Ordering::Equal => {
                            n.wanted.remove(&key);
                            continue;
                        }
                        Ordering::Greater => {
                            n.wanted.remove(&key);
                        }
                    }
                }
                if sender == Some(n.router) || !takes_opaque(version, key, n) {
                    continue;
                }
                n.unacknowledged.insert(key, again);
                n.resend_at.get_or_insert(again);
                added = true;
            }
            if !added {
                continue;
            }
            told = true;
            if let Some(router) = sender {
                // Steps 3 and 4: those that lead the link see to it.
                let led = i.neighbors.get(&router).is_some_and(|n| {
                    let id = neighbor_identity(version, n);
                    i.config.kind.has_designated() && (id == i.designated || id == i.backup)
                });
                if led || i.state == InterfaceState::Backup {
                    continue;
                }
                back = true;
            }
            i.flood.insert(key);
        }
        let seconds = self.seconds(now);
        let entry = self.db_mut(at).and_then(|db| db.0.get_mut(&key));
        if let Some(e) = entry.filter(|e| told && e.told == 0) {
            e.told = seconds;
        }
        back
    }

    /// Send what is to be flooded.
    pub(crate) fn send_flood(&mut self, now: Instant, out: &mut Vec<Output>) {
        let seconds = self.seconds(now);
        let waiting: Vec<u32> = (self.interfaces.iter())
            .filter(|(_, i)| !i.flood.is_empty() && i.flood_at.is_none_or(|at| at <= now))
            .map(|(index, _)| *index)
            .collect();
        for index in waiting {
            let Some(i) = self.interfaces.get(&index) else {
                continue;
            };
            let (mut lsas, mut octets, mut done) = (Vec::new(), 0, 0);
            for key in &i.flood {
                if octets >= BURST {
                    break;
                }
                done += 1;
                let at = self.place(key.kind, i);
                if let Some(lsa) = at.and_then(|at| self.aged(at, key, i, seconds)) {
                    octets += lsa.as_bytes().len();
                    lsas.push(lsa);
                }
            }
            let all = self.everybody(i);
            if let Some(i) = self.interfaces.get_mut(&index) {
                let rest = i.flood.iter().nth(done).copied();
                i.flood = rest.map_or_else(Default::default, |key| i.flood.split_off(&key));
                i.flood_at = (!i.flood.is_empty()).then(|| now + PAUSE);
            }
            for to in all {
                self.send_lsas(index, to, lsas.iter().cloned(), now, out);
            }
        }
    }

    /// Send again to `router` what it has not acknowledged in time (§13.6).
    pub(crate) fn resend(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        again: Instant,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let seconds = self.seconds(now);
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get(&router) else {
            return;
        };
        let (mut lsas, mut sent, mut gone, mut octets) = (Vec::new(), Vec::new(), Vec::new(), 0);
        let mut next: Option<Instant> = None;
        for (key, due) in &n.unacknowledged {
            if *due > now {
                next = Some(next.map_or(*due, |at| at.min(*due)));
            } else if octets >= BURST {
                next = Some(now + PAUSE);
            } else if let Some(lsa) =
                (self.place(key.kind, i)).and_then(|at| self.aged(at, key, i, seconds))
            {
                octets += lsa.as_bytes().len();
                lsas.push(lsa);
                sent.push(*key);
            } else {
                gone.push(*key);
            }
        }
        // §13.6: "Retransmitted ... are always sent directly to the neighbor".
        let to = self.address(i, n);
        if let Some(n) = self.neighbor_of(index, router) {
            n.unacknowledged.retain(|k, _| !gone.contains(k));
            n.unacknowledged.extend(sent.iter().map(|k| (*k, again)));
            let sent = (!sent.is_empty()).then_some(again);
            n.resend_at = [next, sent].into_iter().flatten().min();
        }
        self.send_lsas(index, to, lsas, now, out);
    }

    /// The neighbor has these (§13.7).
    pub(crate) fn acknowledged(&mut self, index: u32, router: Ipv4Addr, headers: &[LsaHeader]) {
        let version = self.config.version;
        for header in headers {
            let Some(i) = self.interfaces.get(&index) else {
                return;
            };
            let Some(at) = self.place(header.key.kind, i) else {
                continue;
            };
            let same = (self.db(at).and_then(|db| db.get(&header.key))).is_none_or(|e| {
                // One that is flushed has the number and checksum that it had before.
                let ours = e.lsa.header(version);
                (ours.sequence, ours.checksum) == (header.sequence, header.checksum)
                    && e.leaving == header.is_max_age()
            });
            let Some(n) = self
                .neighbor_of(index, router)
                .filter(|n| n.state >= State::Exchange)
            else {
                return;
            };
            if same && n.unacknowledged.remove(&header.key).is_some() {
                self.let_go.insert((at, header.key));
            }
        }
    }

    /// Send the acknowledgments that waited long enough, or are enough for a
    /// packet.
    pub(crate) fn send_acks(&mut self, now: Instant, out: &mut Vec<Output>) {
        let ready = |i: &Interface| {
            i.ack_at.is_some_and(|at| at <= now)
                || i.acks.len() * HEADER >= usize::from(i.config.longest)
        };
        let waiting: Vec<u32> = (self.interfaces.iter())
            .filter(|(_, i)| ready(i))
            .map(|(index, _)| *index)
            .collect();
        for index in waiting {
            let Some(i) = self.interfaces.get_mut(&index) else {
                continue;
            };
            i.ack_at = None;
            let acks = std::mem::take(&mut i.acks);
            let i = &self.interfaces[&index];
            let (all, room) = (self.everybody(i), (self.room(i) / HEADER).max(1));
            for to in all {
                for part in acks.chunks(room) {
                    self.send(index, to, &Body::Ack(part.to_vec()), now, out);
                }
            }
        }
    }

    /// Remove what has reached `MaxAge` and everybody knows it (§14).
    pub(crate) fn let_go(&mut self, now: Instant) {
        if self.let_go.is_empty() || self.is_exchanging() {
            return;
        }
        let mut again = false;
        for (at, key) in std::mem::take(&mut self.let_go) {
            if !self.leaving.contains(&(at, key)) {
                continue;
            }
            let there = self.interfaces.values();
            let there = there.filter(|i| is_in_scope(&self.config, at, i));
            let mut neighbors = there.flat_map(|i| i.neighbors.values());
            if neighbors.any(|n| n.unacknowledged.contains_key(&key)) {
                continue;
            }
            self.leaving.remove(&(at, key));
            if let Some(db) = self.db_mut(at) {
                db.0.remove(&key);
            }
            again |= self.is_own(key);
        }
        if again {
            // One whose numbers were used up can begin again.
            self.originate_at.get_or_insert(now);
        }
    }

    /// Look at all ages: ours are told anew in time, and the others go when they
    /// are too old (§14).
    pub(crate) fn sweep(&mut self, now: Instant) {
        let seconds = self.seconds(now);
        let links = self.interfaces.iter().map(|(i, x)| (At::Link(*i), &x.db));
        let areas = self.areas.iter().map(|(a, db)| (At::Area(*a), db));
        let mut next: Option<u32> = None;
        let mut due = Vec::new();
        for (at, db) in links.chain(areas).chain([(At::As, &self.external)]) {
            for (key, e) in db.0.iter().filter(|(_, e)| !e.leaving) {
                let own = self.is_own(*key);
                let when = e.when(if own { REFRESH } else { MAX_AGE });
                if when <= seconds {
                    due.push((at, *key, own));
                } else {
                    next = Some(next.map_or(when, |n| n.min(when)));
                }
            }
        }
        self.sweep_at = next.map(|at| at.max(seconds + SWEEP));
        for (at, key, own) in due {
            if own {
                self.refresh(at, key, now);
            } else {
                self.expire(at, key, now);
            }
        }
    }

    /// Have everybody drop an LSA: flood it with an age of `MaxAge` (§14.1).
    pub(crate) fn expire(&mut self, at: At, key: LsaKey, now: Instant) {
        let version = self.config.version;
        let Some(e) = self
            .db(at)
            .and_then(|db| db.get(&key))
            .filter(|e| !e.leaving)
        else {
            return;
        };
        let mut lsa = e.lsa.clone();
        lsa.set_age(MAX_AGE);
        let header = lsa.header(version);
        if self.install(at, lsa, now) {
            self.disturb(at, key, None, now);
        }
        self.flood(at, key, &header, None, now);
    }
}

/// Whether LSAs of the database `at` go out of `i` (§13.3).
pub(crate) fn is_in_scope(config: &Config, at: At, i: &Interface) -> bool {
    match at {
        At::Link(link) => link == i.config.index,
        At::Area(area) => area == i.config.area,
        // §13.3: "AS-external-LSAs are not flooded over virtual links" either.
        At::As => {
            !matches!(i.config.kind, Kind::Virtual { .. })
                && (config.areas.get(&i.config.area)).is_some_and(|a| a.kind.takes_externals())
        }
    }
}
