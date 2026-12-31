//! Peers that read more slowly than there is something to tell them.
//!
//! What changes is put in a queue for each peer, and one that reads nothing for a while must
//! neither have it grow for ever nor lose its session for that (RFC 4271 §9.2 has no word on
//! how soon a peer is told). So once a peer is behind ([`Sink::behind`]) its queue is left
//! alone, and pacing holds back what changes, as it does within a
//! `MinRouteAdvertisementIntervalTimer` ([`crate::pacing`]): a destination once, with what the
//! peer has of it. Only what is withdrawn goes, which for a destination is once too. That is
//! bounded by the table, however long it takes and however often a route changes. When the peer
//! has read what there was, it is told of each destination held back as it is then, a page at a
//! time ([`Rib::catch_up`]).
//!
//! One that takes nothing at all loses its session by the `SendHoldTimer` (RFC 9687).

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::addpath::Sync;
use crate::export::{Batch, Octets};
use crate::pacing::Pacing;
use crate::{PeerState, Rib, Sessions, Sink};

impl Sessions {
    /// The peers, among which are all of which `has` is true: none if there are none, by `may`,
    /// which says whether there may be some and is set where one comes to have it.
    ///
    /// Time: O(1) while there are none.
    pub(crate) fn those_with(
        &self,
        may: &AtomicBool,
        has: impl Fn(&PeerState) -> bool,
    ) -> impl Iterator<Item = &PeerState> {
        let all = || self.peers.iter().flatten();
        let some = may.load(Ordering::Relaxed) && all().any(has);
        if !some {
            // One thread owns the table: nobody sets it meanwhile.
            may.store(false, Ordering::Relaxed);
        }
        some.then(all).into_iter().flatten()
    }

    /// Take note of the peers that are behind by what was put in `out`.
    ///
    /// Time: O(1) while there are none.
    pub(crate) fn note_behind(&mut self, out: &mut impl Sink) {
        for addr in out.behind() {
            let Some(id) = self.up_id(addr) else { continue };
            if self.peer(id).behind.is_none() {
                self.peer_mut(id).behind = Some(Vec::new());
                *self.some_behind.get_mut() = true;
                self.regroup();
            }
        }
    }
}

impl Rib {
    /// The peers that are behind, each to be told of what it missed ([`Rib::catch_up`]) once
    /// it has read what waits for it.
    pub fn behind(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let peers = (self.s).those_with(&self.s.some_behind, |p| p.behind.is_some());
        peers
            .filter(|p| !p.leaving && p.behind.is_some())
            .map(|p| p.info.addr)
    }

    /// `addr` has read what there was for it: tell it of a page of the destinations that it was
    /// not told of, as they are now. It is behind until there is none left.
    ///
    /// Time: O(n), n the destinations of a page; and once for all of them, O(m), m as many as
    /// they are.
    pub fn catch_up(&mut self, addr: IpAddr, now: Instant, out: &mut impl Sink) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        self.s.tick(now);
        let page = self.s.page;
        let state = self.s.peer_mut(id);
        let Some(mut next) = state.behind.take() else {
            return;
        };
        if next.is_empty() {
            for (family, pacing) in state.pacing.iter() {
                next.extend(pacing.put_off().into_iter().map(|p| (family, p)));
            }
        }
        let mut of_page = next.split_off(next.len().saturating_sub(page));
        next.shrink_to(2 * next.len());
        // Still behind meanwhile, for what is held back stays so.
        state.behind = Some(next);
        of_page.sort_unstable_by_key(|(family, _)| *family);
        let (mut done, mut sent) = (0, 0);
        for of_family in of_page.chunk_by(|a, b| a.0 == b.0) {
            let family = of_family[0].0;
            let paths = self.s.peer(id).info.path_limit(family).is_some();
            let (mut batch, mut octets) = (Batch::default(), Octets::default());
            for &(_, prefix) in of_family {
                if self.s.is_full(sent + octets.of(&batch)) {
                    break;
                }
                done += 1;
                let pacing = self.s.peer_mut(id).pacing.get_mut(family);
                // It may have gone since, or have been sent with a table.
                let Some(held) = pacing.and_then(|p| p.take_put_off(prefix)) else {
                    continue;
                };
                let dest = self.tables.get(family).and_then(|t| t.get(prefix));
                if paths {
                    // RFC 7911 §5: the paths the destination has now.
                    (self.s).sync_paths(id, family, prefix, dest, Sync::Release, &mut batch);
                    continue;
                }
                let after = self.s.choose(id, family, prefix, dest);
                (self.s).release(id, family, prefix, held, after, &mut batch);
            }
            if let Some(pacing) = self.s.peer_mut(id).pacing.get_mut(family) {
                pacing.compact();
            }
            sent += octets.of(&batch);
            self.s.send(id, family, batch, out);
            if self.s.is_full(sent) {
                break;
            }
        }
        let state = self.s.peer_mut(id);
        let left = state.behind.get_or_insert_default();
        left.extend(of_page.drain(done..));
        // Others may have come while these were waiting.
        if left.is_empty() && state.pacing.values().all(Pacing::puts_off_none) {
            state.behind = None;
            self.s.regroup();
        }
    }
}
