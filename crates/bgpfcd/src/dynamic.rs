//! Dynamic neighbors: an address in the range of a `dynamic-neighbors` block
//! that connects to us is a neighbor from then on, until it has had no
//! session for a while (`docs/config.md`, "Dynamic neighbors").
//!
//! The coordinator's configuration, unlike the file, has a neighbor for
//! each. One comes and goes as a reload that adds or removes it would have
//! it, and a reload takes over those there are
//! ([`Config::adopt_dynamic`](bgpfc_config::Config::adopt_dynamic)).
//!
//! Implements: RFC 4271 §8.2.1, the optional
//! `AcceptConnectionsUnconfiguredPeers`, for the ranges configured; §8.1.1,
//! `PassiveTcpEstablishment`, which every such neighbor has.

use std::collections::HashMap;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_config::Config;
use bgpfc_config::ast::Neighbor;
use bgpfc_config::bird::Numbered;

use crate::messages::RibMsg;
use crate::peer::PeerHandle;
use crate::{Coordinator, coordinator, prepare_peer, wiring};

/// How often the neighbors that have gone are looked for.
pub(crate) const LOOK: Duration = Duration::from_secs(5);

/// How often the log says that a range has no place left.
const SAY_FULL: Duration = Duration::from_secs(60);

/// What the coordinator remembers of dynamic neighbors.
#[derive(Debug, Default)]
pub(crate) struct Past {
    /// When the log last said that a range is at its limit.
    full_said: Option<Instant>,
    let_go: LetGo,
    /// How many each protocol of a file in BIRD's language has had, by which the next is called.
    numbers: HashMap<Arc<str>, u32>,
}

impl Past {
    /// What the next neighbor in the range of a protocol is called: with a number that none has
    /// had, as BIRD counts them.
    fn next_name(&mut self, names: &Numbered, config: &Config) -> String {
        let last = self.numbers.entry(Arc::clone(&names.protocol)).or_default();
        loop {
            *last = last.wrapping_add(1);
            let name = names.name(*last);
            let is_neighbor = |n: &Neighbor| n.name.as_ref() == Some(&name);
            let mut protocols = config.bird.iter().flat_map(|b| &b.protocols);
            if !config.neighbors.iter().any(is_neighbor) && !protocols.any(|p| *p.name == *name) {
                return name;
            }
        }
    }
}

/// The neighbors that were let go since their memory was returned to the
/// system. The C library keeps it, spread over the threads that had it, so
/// that thousands that come and go would leave bgpfcd at many times what it
/// uses.
#[derive(Debug, Default)]
struct LetGo {
    count: usize,
    last: Option<Instant>,
}

impl LetGo {
    /// Fewer than this are not worth it.
    const WORTH: usize = 100;

    /// `count` went at `now`.
    fn add(&mut self, count: usize, now: Instant) {
        self.count += count;
        self.last = Some(now);
    }

    /// Whether memory will have to be returned.
    fn is_waiting(&self) -> bool {
        self.count >= LetGo::WORTH
    }

    /// Whether to return it now: once the threads of the last to go had the
    /// time to end.
    fn check(&mut self, now: Instant) -> bool {
        let due = self.is_waiting() && self.last.is_some_and(|at| now >= at + LOOK);
        if due {
            *self = LetGo::default();
        }
        due
    }
}

impl Coordinator<'_> {
    /// Take a connection from `from`, which had no peer thread when the
    /// listener looked.
    pub(crate) fn welcome(&mut self, stream: TcpStream, from: IpAddr, now: Instant) {
        // Another connection of its may have come first.
        let known = self.table.read().ok().and_then(|t| t.get(&from).cloned());
        if let Some(peer) = known {
            coordinator::hand_over(stream, &peer);
            return;
        }
        let Some(range) = self.config.dynamic_for(from) else {
            bgpfc_log::debug!("connection from unconfigured address", from = from);
            return;
        };
        let there = self.config.neighbors.iter();
        let there = there.filter(|n| n.range == Some(range.prefix)).count();
        if there >= usize::try_from(range.limit).unwrap_or(usize::MAX) {
            if self.dynamic.full_said.is_none_or(|at| now >= at + SAY_FULL) {
                self.dynamic.full_said = Some(now);
                bgpfc_log::warn!(
                    "dynamic-neighbors at its limit, closing",
                    from = from,
                    range = range.prefix,
                    limit = range.limit
                );
            }
            return;
        }
        let mut neighbor = range.at(from);
        neighbor.name = (range.names.as_ref()).map(|n| self.dynamic.next_name(n, &self.config));
        let auth = self.auths.get(&range.prefix);
        let peer = prepare_peer(
            &self.config,
            &neighbor,
            auth,
            &self.rib_tx,
            &self.table,
            &self.restart,
        );
        let handle = self.table.read().ok().and_then(|t| t.get(&from).cloned());
        // Refused, it takes no place.
        let Some(handle) = handle.filter(|h| coordinator::admit(&stream, h)) else {
            if let Ok(mut table) = self.table.write() {
                table.remove(&from);
            }
            return;
        };
        self.has_one_more(&neighbor);
        self.config.neighbors.push(neighbor);
        let peer = peer.drained(self.drains.state(from));
        peer.equipped(&self.bfd, &self.mrt, &self.signing).start();
        coordinator::pass_on(stream, &handle);
    }

    /// Let go of the dynamic neighbors that have had no session for a
    /// while. One that is shut down by order stays, so that it does not
    /// come back as if it were not.
    pub(crate) fn retire(&mut self, now: Instant) {
        if self.dynamic.let_go.check(now) {
            bgpfc_sys::give_back_free_memory();
        }
        let gone: Vec<IpAddr> = {
            let Ok(table) = self.table.read() else {
                return;
            };
            (self.config.neighbors.iter())
                .filter(|n| n.range.is_some() && !self.drains.is_ordered(n.addr))
                .filter(|n| {
                    let from = table.get(&n.addr).and_then(PeerHandle::unused_from);
                    from.is_some_and(|at| at <= now)
                })
                .map(|n| n.addr)
                .collect()
        };
        if gone.is_empty() {
            return;
        }
        for addr in &gone {
            bgpfc_log::info!("dynamic neighbor gone", peer = addr);
            self.remove_peer(*addr);
        }
        self.dynamic.let_go.add(gone.len(), now);
        self.config.neighbors.retain(|n| !gone.contains(&n.addr));
        self.neighbors_changed();
    }

    /// Whether there are neighbors that may go, or that left memory behind.
    pub(crate) fn has_dynamic(&self) -> bool {
        self.dynamic.let_go.is_waiting() || self.config.neighbors.iter().any(|n| n.range.is_some())
    }

    /// Tell who keeps something for each neighbor of `new`, which joins them, alone: thousands
    /// may come at once.
    fn has_one_more(&mut self, new: &Neighbor) {
        self.history.config_differs();
        self.drains.add(new);
        // Before its session starts, which comes up with these.
        let told = Box::new(wiring::new_neighbor(new));
        let _ = self.rib_tx.send(RibMsg::AddNeighbor(told));
        if new.bfd.is_some() {
            let there = self.config.neighbors.iter().chain([new]);
            self.bfd
                .configure(crate::bfd::settings(there, &self.watched));
        }
    }

    /// Tell who keeps something for each neighbor which there are now.
    fn neighbors_changed(&mut self) {
        self.history.config_differs();
        self.drains.configure(&self.config);
        self.neighbor_settings(&self.config);
        self.bfd
            .configure(crate::bfd::settings(&self.config.neighbors, &self.watched));
    }
}

#[cfg(test)]
#[path = "dynamic_tests.rs"]
mod tests;
