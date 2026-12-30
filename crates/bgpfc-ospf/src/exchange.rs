//! How two routers get the same database: who leads, telling what there is, and
//! fetching what is missing.
//!
//! Implements: RFC 2328 §10.3, §10.6 to §10.9 (database exchange); RFC 5340
//! §4.2.1.2, §4.2.2.2.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Bound;
use std::time::{Duration, Instant};

use crate::Version;
use crate::config::Kind;
use crate::db::{Db, Seconds};
use crate::engine::{At, Drop, Ospf, Output};
use crate::interface::Interface;
use crate::lsa::{HEADER, LsType, Lsa, LsaHeader, LsaKey, Scope};
use crate::neighbor::{Neighbor, State, Told};
use crate::packet::{Body, Description, Flags, Options};

/// Octets of one entry in a Link State Request.
const REQUEST: usize = 12;

impl Ospf {
    fn neighbor(&mut self, index: u32, router: Ipv4Addr) -> Option<&mut Neighbor> {
        self.interfaces.get_mut(&index)?.neighbors.get_mut(&router)
    }

    fn retransmit(&self, index: u32) -> Duration {
        let seconds = self.interfaces.get(&index).map(|i| i.config.retransmit);
        Duration::from_secs(seconds.unwrap_or(5).into())
    }

    /// Where packets for one neighbor go: on a link of two always to the group
    /// (§8.1).
    pub(crate) fn address(&self, i: &Interface, n: &Neighbor) -> IpAddr {
        if i.config.kind == Kind::PointToPoint {
            self.group(i, true)
        } else {
            n.address
        }
    }

    /// Begin, or begin again, to exchange databases (§10.3).
    pub(crate) fn start_exchange(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        why: &'static str,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let first = self.seconds(now);
        self.set_state(index, router, State::ExStart, why, now, out);
        let Some(n) = self.neighbor(index, router) else {
            return;
        };
        // "If this is the first time that an adjacency has been attempted, the DD
        // sequence number should be assigned some unique value (like the time of
        // day clock)."
        n.sequence = if n.sequence == 0 {
            first
        } else {
            n.sequence.wrapping_add(1)
        };
        n.master = true;
        self.describe(index, router, now, out);
    }

    /// Send the next Description: the first one, or a part of the database.
    fn describe(&mut self, index: u32, router: Ipv4Addr, now: Instant, out: &mut Vec<Output>) {
        let version = self.config.version;
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get(&router) else {
            return;
        };
        let options = self.options(i.config.area);
        let options = options
            .with(i.config.auth.options(version))
            .with_if(version == Version::V2, Options::OPAQUE);
        // §A.3.3: "Interface MTU should be set to 0 in Database Description packets sent over
        // virtual links."
        let is_virtual = matches!(i.config.kind, Kind::Virtual { .. });
        let mtu = if is_virtual { 0 } else { i.config.mtu };
        let mut told = n.told;
        let mut flags = Flags::default().with_if(n.master, Flags::MASTER);
        let mut headers = Vec::new();
        if n.state == State::ExStart {
            flags = Flags(Flags::INIT.0 | Flags::MORE.0 | Flags::MASTER.0);
        } else {
            let room = (self.room(i) - Description::size(version)) / HEADER;
            headers = self.next_headers(i, n, &mut told, room, now);
            flags = flags.with_if(told != Told::Everything, Flags::MORE);
        }
        let again = now + self.retransmit(index);
        let Some(n) = self.neighbor(index, router) else {
            return;
        };
        n.told = told;
        let description = Description {
            mtu,
            options,
            flags,
            sequence: n.sequence,
            headers,
        };
        n.sent = Some(description);
        n.describe_at = n.master.then_some(again);
        self.describe_again(index, router, now, out);
    }

    /// Send the last Description, for the first time or again.
    fn describe_again(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get(&router) else {
            return;
        };
        if let Some(d) = n.sent.clone() {
            let to = self.address(i, n);
            self.send(index, to, &Body::Description(d), now, out);
        }
    }

    /// The next `room` LSAs that `n` is to be told of, from `told` on.
    fn next_headers(
        &self,
        i: &Interface,
        n: &Neighbor,
        told: &mut Told,
        room: usize,
        now: Instant,
    ) -> Vec<LsaHeader> {
        let version = self.config.version;
        let now = self.seconds(now);
        let mut headers = Vec::new();
        let area = i.config.area;
        let is_virtual = matches!(i.config.kind, Kind::Virtual { .. });
        // The databases one after the other; `None` once all of one is told.
        let mut part = |db: Option<&Db>, after: Option<LsaKey>| -> Option<LsaKey> {
            let from = after.map_or(Bound::Unbounded, Bound::Excluded);
            for (key, e) in db
                .into_iter()
                .flat_map(|d| d.0.range((from, Bound::Unbounded)))
            {
                if headers.len() == room {
                    return headers.last().map(|h: &LsaHeader| h.key);
                }
                // §10.3: one of MaxAge is not described; it is being flooded.
                let header = e.header(version, now);
                if !header.is_max_age() && takes_opaque(version, *key, n) {
                    headers.push(header);
                }
            }
            None
        };
        loop {
            *told = match *told {
                Told::Nothing => part(Some(&i.db), None).map_or(Told::Links, Told::Link),
                Told::Link(k) => part(Some(&i.db), Some(k)).map_or(Told::Links, Told::Link),
                Told::Links => part(self.areas.get(&area), None).map_or(Told::Areas, Told::Area),
                Told::Area(k) => {
                    part(self.areas.get(&area), Some(k)).map_or(Told::Areas, Told::Area)
                }
                // §10.3: nor "across virtual adjacencies".
                Told::Areas if !self.takes_externals(area) || is_virtual => Told::Everything,
                Told::Areas => part(Some(&self.external), None).map_or(Told::Everything, Told::As),
                Told::As(k) => {
                    part(Some(&self.external), Some(k)).map_or(Told::Everything, Told::As)
                }
                Told::Everything => return headers,
            };
            if matches!(told, Told::Link(_) | Told::Area(_) | Told::As(_)) {
                return headers;
            }
        }
    }

    /// A Description came (§10.6).
    pub(crate) fn described(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        d: &Description,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let us = self.config.router;
        let Some(i) = self.interfaces.get_mut(&index) else {
            return Ok(());
        };
        if d.mtu > i.config.mtu && !i.config.ignore_mtu {
            return Err(Drop::Mtu);
        }
        // "Init: The neighbor state machine should be executed with the event 2-WayReceived [...] If
        // the new state is ExStart, the processing of the current packet should then continue".
        if i.neighbors
            .get(&router)
            .is_some_and(|n| n.state == State::Init)
        {
            self.two_way(index, router, now, out);
        }
        let i = self.interfaces.get_mut(&index);
        let Some(n) = i.and_then(|i| i.neighbors.get_mut(&router)) else {
            return Ok(());
        };
        let this = (d.flags, d.options, d.sequence);
        let again = n.last == Some(this);
        match n.state {
            State::Down | State::Init | State::TwoWay => return Ok(()),
            State::ExStart => {
                let first = Flags(Flags::INIT.0 | Flags::MORE.0 | Flags::MASTER.0);
                if d.flags == first && d.headers.is_empty() && router > us {
                    n.master = false;
                    n.sequence = d.sequence;
                } else if !d.flags.has(Flags::INIT)
                    && !d.flags.has(Flags::MASTER)
                    && d.sequence == n.sequence
                    && router < us
                {
                    n.master = true;
                } else {
                    return Ok(());
                }
                n.options = d.options;
                n.describe_at = None;
                self.set_state(index, router, State::Exchange, "negotiation done", now, out);
            }
            State::Exchange | State::Loading | State::Full if again => {
                // "If the router is a slave ... must respond ... by resending the
                // previous".
                if !n.master {
                    self.describe_again(index, router, now, out);
                }
                return Ok(());
            }
            State::Loading | State::Full => {
                self.start_exchange(index, router, "sequence number mismatch", now, out);
                return Ok(());
            }
            State::Exchange => {
                let expected = if n.master {
                    n.sequence
                } else {
                    n.sequence.wrapping_add(1)
                };
                if d.flags.has(Flags::MASTER) == n.master
                    || d.flags.has(Flags::INIT)
                    || d.options != n.options
                    || d.sequence != expected
                {
                    self.start_exchange(index, router, "sequence number mismatch", now, out);
                    return Ok(());
                }
            }
        }
        if let Some(n) = self.neighbor(index, router) {
            n.last = Some(this);
        }
        self.look_at_headers(index, router, d, now, out);
        Ok(())
    }

    /// Note what of `d` we do not have, and go on.
    fn look_at_headers(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        d: &Description,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let (version, seconds) = (self.config.version, self.seconds(now));
        let mut wanted = Vec::new();
        for header in &d.headers {
            let place = (self.place(header.key.kind, i))
                .filter(|at| self.is_acceptable(header.key.kind, i) && self.db(*at).is_some());
            let Some(at) = place else {
                self.start_exchange(index, router, "unknown lsa described", now, out);
                return;
            };
            let ours = self.db(at).and_then(|db| db.get(&header.key));
            if ours.is_none_or(|e| header.recency(&e.header(version, seconds)).is_gt()) {
                wanted.push(*header);
            }
        }
        let Some(n) = self.neighbor(index, router) else {
            return;
        };
        n.wanted.extend(wanted.into_iter().map(|h| (h.key, h)));
        let more = d.flags.has(Flags::MORE);
        let mut done = false;
        if n.master {
            n.sequence = n.sequence.wrapping_add(1);
            if n.told == Told::Everything && !more {
                n.describe_at = None;
                done = true;
            } else {
                self.describe(index, router, now, out);
            }
        } else {
            n.sequence = d.sequence;
            self.describe(index, router, now, out);
            done = !more
                && self
                    .neighbor(index, router)
                    .is_some_and(|n| n.told == Told::Everything);
        }
        if done {
            // §10.3, ExchangeDone.
            self.set_state(index, router, State::Loading, "exchange done", now, out);
        }
        self.ask(index, router, now, out);
    }

    /// Whether LSAs of `kind` are taken on `i` at all: RFC 2328 §13 steps 2 and 3,
    /// and those of a scope that nobody knows (RFC 5340 §4.5.1).
    pub(crate) fn is_acceptable(&self, kind: LsType, i: &Interface) -> bool {
        let v3 = self.config.version == Version::V3;
        if !kind.is_known(self.config.version) && !v3 {
            return false;
        }
        match kind.scope() {
            Some(Scope::As) => {
                !matches!(i.config.kind, Kind::Virtual { .. })
                    && self.takes_externals(i.config.area)
            }
            Some(_) => true,
            None => false,
        }
    }

    /// Ask for more of what is wanted, if nothing asked for is still to come
    /// (§10.9), or say that everything is here.
    pub(crate) fn ask(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let room = self.room(i) / REQUEST;
        let again = now + self.retransmit(index);
        let Some(n) = self.neighbor(index, router) else {
            return;
        };
        if n.wanted.is_empty() {
            n.ask_at = None;
            n.asked.clear();
            if n.state == State::Loading {
                self.set_state(index, router, State::Full, "loading done", now, out);
            }
            return;
        }
        if n.state < State::Exchange || n.asked.iter().any(|k| n.wanted.contains_key(k)) {
            return;
        }
        n.asked = n.wanted.keys().take(room).copied().collect();
        n.ask_at = Some(again);
        self.ask_again(index, router, now, out);
    }

    /// What a neighbor was asked for may have come from another one.
    pub(crate) fn go_on_loading(&mut self, now: Instant, out: &mut Vec<Output>) {
        let is_served = |n: &Neighbor| {
            n.state == State::Loading && n.wanted.is_empty()
                || !n.asked.is_empty() && !n.asked.iter().any(|k| n.wanted.contains_key(k))
        };
        let served: Vec<(u32, Ipv4Addr)> = (self.interfaces.iter())
            .flat_map(|(index, i)| i.neighbors.values().map(|n| (*index, n)))
            .filter(|(_, n)| is_served(n))
            .map(|(index, n)| (index, n.router))
            .collect();
        for (index, router) in served {
            self.ask(index, router, now, out);
        }
    }

    fn ask_again(&mut self, index: u32, router: Ipv4Addr, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get(&router) else {
            return;
        };
        let left = n.asked.iter().filter(|k| n.wanted.contains_key(k));
        let keys: Vec<LsaKey> = left.copied().collect();
        let to = self.address(i, n);
        self.send(index, to, &Body::Request(keys), now, out);
    }

    /// The neighbor wants these (§10.7).
    pub(crate) fn requested(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        keys: &[LsaKey],
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let Some(n) = i
            .neighbors
            .get(&router)
            .filter(|n| n.state >= State::Exchange)
        else {
            return;
        };
        let seconds = self.seconds(now);
        let find = |key: &LsaKey| self.aged(self.place(key.kind, i)?, key, i, seconds);
        // Each once: a request has room for one key thousands of times.
        let keys: BTreeSet<LsaKey> = keys.iter().copied().collect();
        let found: Option<Vec<Lsa>> = keys.iter().map(find).collect();
        let to = self.address(i, n);
        for key in &keys {
            let at = self
                .interfaces
                .get(&index)
                .and_then(|i| self.place(key.kind, i));
            let entry = at
                .and_then(|at| self.db_mut(at))
                .and_then(|db| db.0.get_mut(key));
            if let Some(e) = entry.filter(|e| e.told == 0) {
                e.told = seconds;
            }
        }
        match found {
            Some(lsas) => self.send_lsas(index, to, lsas, now, out),
            None => self.start_exchange(index, router, "bad ls request", now, out),
        }
    }

    /// An LSA with the age that it has when it gets across (§13.3: "the LS age ...
    /// must be incremented by `InfTransDelay`").
    pub(crate) fn aged(&self, at: At, key: &LsaKey, i: &Interface, now: Seconds) -> Option<Lsa> {
        let e = self.db(at)?.get(key)?;
        let mut lsa = e.lsa.clone();
        lsa.set_age(e.age(now).saturating_add(i.config.delay));
        Some(lsa)
    }

    /// Send `lsas` in as many Updates as they need.
    pub(crate) fn send_lsas(
        &mut self,
        index: u32,
        to: IpAddr,
        lsas: impl IntoIterator<Item = Lsa>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        // One that is too long for a packet goes alone, in fragments (§A.1).
        let room = self.room(i) - 4;
        let mut batch: Vec<Lsa> = Vec::new();
        let mut used = 0;
        for lsa in lsas {
            let len = lsa.as_bytes().len();
            if used + len > room && !batch.is_empty() {
                let full = std::mem::take(&mut batch);
                self.send(index, to, &Body::Update(full), now, out);
                used = 0;
            }
            used += len;
            batch.push(lsa);
        }
        if !batch.is_empty() {
            self.send(index, to, &Body::Update(batch), now, out);
        }
    }

    /// Send again what `router` did not answer.
    pub(crate) fn tick_neighbor(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let again = now + self.retransmit(index);
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        let Some(n) = self.neighbor(index, router) else {
            return;
        };
        let (describe, ask, resend) = (due(n.describe_at), due(n.ask_at), due(n.resend_at));
        if describe {
            n.describe_at = Some(again);
        }
        if ask {
            n.ask_at = Some(again);
        }
        if describe {
            self.describe_again(index, router, now, out);
        }
        if ask {
            self.ask_again(index, router, now, out);
        }
        if resend {
            self.resend(index, router, again, now, out);
        }
    }
}

/// RFC 5250 §3.1: opaque LSAs go only to neighbors that take them.
pub(crate) fn takes_opaque(version: Version, key: LsaKey, n: &Neighbor) -> bool {
    let opaque = version == Version::V2 && matches!(key.kind.0 & 0xff, 9..=11);
    !opaque || n.options.has(Options::OPAQUE)
}
