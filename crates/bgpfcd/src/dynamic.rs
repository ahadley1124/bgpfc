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

use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::peer::PeerHandle;
use crate::{Coordinator, coordinator, prepare_peer};

/// How often the neighbors that have gone are looked for.
pub(crate) const LOOK: Duration = Duration::from_secs(5);

/// How often the log says that a range has no place left.
const SAY_FULL: Duration = Duration::from_secs(60);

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
            if self.full_said.is_none_or(|at| now >= at + SAY_FULL) {
                self.full_said = Some(now);
                bgpfc_log::warn!(
                    "dynamic-neighbors at its limit, closing",
                    from = from,
                    range = range.prefix,
                    limit = range.limit
                );
            }
            return;
        }
        let neighbor = range.at(from);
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
        self.config.neighbors.push(neighbor);
        self.neighbors_changed();
        let peer = peer.drained(self.drains.state(from));
        peer.watched_by(&self.bfd).logged_to(self.mrt.log()).start();
        coordinator::pass_on(stream, &handle);
    }

    /// Let go of the dynamic neighbors that have had no session for a
    /// while. One that is shut down by order stays, so that it does not
    /// come back as if it were not.
    pub(crate) fn retire(&mut self, now: Instant) {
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
        self.config.neighbors.retain(|n| !gone.contains(&n.addr));
        self.neighbors_changed();
    }

    /// Whether there are neighbors that may go.
    pub(crate) fn has_dynamic(&self) -> bool {
        self.config.neighbors.iter().any(|n| n.range.is_some())
    }

    /// Tell who keeps something for each neighbor which there are now.
    fn neighbors_changed(&mut self) {
        self.drains.configure(&self.config);
        self.neighbor_settings(&self.config);
        self.bfd
            .configure(crate::bfd::settings(&self.config, &self.watched));
    }
}

#[cfg(test)]
#[path = "dynamic_tests.rs"]
mod tests;
