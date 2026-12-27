//! Helping a neighbor that starts again: our LSAs go on saying that it is there.
//!
//! Implements: RFC 3623 §3 (the helper), §A; RFC 5187 §2 (version 3).

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::Version;
use crate::body::GraceBody;
use crate::config::{Kind, Restart};
use crate::engine::{At, Event, Ospf, Output};
use crate::flood::is_in_scope;
use crate::interface::{NOBODY, neighbor_identity};
use crate::lsa::{Lsa, LsaKey};
use crate::neighbor::{Grace, Neighbor, State};

impl Ospf {
    /// A grace-LSA came on the interface `index` (§3.1), or one goes (§3.2, event 1).
    pub(crate) fn asked_for_help(
        &mut self,
        index: u32,
        lsa: &Lsa,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let version = self.config.version;
        let header = lsa.header(version);
        let Ok(body) = GraceBody::read(lsa.body()) else {
            return;
        };
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        // "On broadcast, NBMA and Point-to-MultiPoint segments, the neighbor relationship with X is
        // identified by the IP interface address in the body", otherwise by its Router ID.
        let is_two = matches!(i.config.kind, Kind::PointToPoint | Kind::Virtual { .. });
        let by_address = version == Version::V2 && !is_two;
        let is_it = |n: &&Neighbor| match body.address {
            Some(address) if by_address => n.address == IpAddr::V4(address),
            _ => !by_address && n.router == header.key.router,
        };
        let Some(n) = i.neighbors.values().find(is_it) else {
            return;
        };
        let (router, is_helped) = (n.router, n.grace.is_some());
        if header.is_max_age() {
            self.end_help(index, router, "it is back", now, out);
            return;
        }
        let left = body.period.saturating_sub(header.age.into());
        // Checks 1 to 4; "If Y was already helping X [...] the grace period should be updated".
        let is_level = n.state == State::Full && !self.owes_news(index, n);
        if left == 0 || self.config.restart != Restart::Helps || !(is_helped || is_level) {
            return;
        }
        let grace = Grace {
            until: now + Duration::from_secs(left.into()),
            why: "grace period over",
        };
        let n = self.interfaces.get_mut(&index);
        if let Some(n) = n.and_then(|i| i.neighbors.get_mut(&router)) {
            n.grace = Some(grace);
            out.push(Output::Event(Event::Helping {
                interface: index,
                router,
                period: left,
            }));
        }
    }

    /// Check 2: whether an LSA that says something new is still on its way to `n`.
    fn owes_news(&self, index: u32, n: &Neighbor) -> bool {
        let Some(i) = self.interfaces.get(&index) else {
            return false;
        };
        let topology = n.unacknowledged.keys().filter(|k| k.kind.is_of_topology());
        let mut entries = topology.filter_map(|k| self.db(self.place(k.kind, i)?)?.get(k));
        entries.any(|e| e.is_news)
    }

    /// The LSA `key` of the database `at` says something new, and came from `from` unless it is
    /// ours. Neighbors that would have got it are helped no longer (§3.2, event 3).
    pub(crate) fn disturb(
        &mut self,
        at: At,
        key: LsaKey,
        from: Option<(u32, Ipv4Addr)>,
        now: Instant,
    ) {
        if !key.kind.is_of_topology() {
            return;
        }
        for (index, i) in &mut self.interfaces {
            if !i.is_helping() || !is_in_scope(&self.config, at, i) {
                continue;
            }
            for n in i.neighbors.values_mut() {
                if from != Some((*index, n.router))
                    && let Some(grace) = &mut n.grace
                {
                    *grace = Grace {
                        until: now,
                        why: "topology changed",
                    };
                }
            }
        }
    }

    /// Help `router` no longer: "it reoriginates its LSAs based on the current state of its
    /// adjacency" (§3.2).
    pub(crate) fn end_help(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        why: &'static str,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let version = self.config.version;
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get_mut(&router) else {
            return;
        };
        if n.grace.take().is_none() {
            return;
        }
        let is_there = n.state > State::Down;
        // It leads the link and has yet to find that out by our Hellos (§2.1 step 3). Once it says
        // so, or something else, that is the event that has us choose.
        let id = neighbor_identity(version, n);
        let waits = is_there && id == i.designated && n.designated == NOBODY;
        if !is_there {
            i.neighbors.remove(&router);
        }
        out.push(Output::Event(Event::Helped {
            interface: index,
            router,
            why,
        }));
        // a) to d).
        self.changed(now);
        if !waits {
            self.elect(index, now, out);
        }
    }
}
