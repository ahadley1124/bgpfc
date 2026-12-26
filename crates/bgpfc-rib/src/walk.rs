//! The Adj-RIB-Out in pages: the initial update of a session (RFC 4271 §9.2)
//! and what a route refresh asks for (RFC 2918 §4) are a whole table, and a
//! neighbor may be slower than we are by any factor. The caller says when it
//! has room for the next page ([`Rib::more`]), so that no more than a page
//! waits for a slow one, and no other input waits for more than a page.
//!
//! In between the table changes. Over the first walk of a family the neighbor
//! has nothing of the destinations not reached yet, so it is told of a change
//! to one when the walk gets there ([`Sessions::reached`]). Over a later one it
//! has them all, and is told of each change as it comes.

use std::net::IpAddr;
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::route_refresh::RouteRefreshMessage;
use bgpfc_wire::types::AddressFamily;

use crate::addpath::Sync;
use crate::export::Batch;
use crate::store::PeerId;
use crate::{Output, Rib, Sessions, Sink, count, refresh};

/// A neighbor's way through the table of a family.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Walk {
    family: AddressFamily,
    /// The last destination it was sent; `None` before it began.
    at: Option<Prefix>,
    why: Why,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// The initial update.
    First,
    /// A route refresh, or room for routes held back by a limit: `marked`
    /// with a `BoRR` before and an `EoRR` after it (RFC 7313 §4).
    Again { marked: bool },
}

impl Walk {
    pub(crate) fn first(family: AddressFamily) -> Walk {
        Walk {
            family,
            at: None,
            why: Why::First,
        }
    }

    pub(crate) fn again(family: AddressFamily, marked: bool) -> Walk {
        Walk {
            family,
            at: None,
            why: Why::Again { marked },
        }
    }
}

impl Sessions {
    /// Whether peer `id` is to know of `prefix` yet: not while its first walk
    /// of the family is on the way there. O(1).
    pub(crate) fn reached(&self, id: PeerId, family: AddressFamily, prefix: Prefix) -> bool {
        !self.awaits_filter(id, family)
            && (self.peer(id).walks.iter())
                .find(|w| w.family == family && w.why == Why::First)
                .is_none_or(|w| w.at.is_some_and(|at| prefix <= at))
    }
}

impl Rib {
    /// Send a table to a peer in pages of `destinations`: the first at once,
    /// each further one when [`Rib::more`] says so. All in one until then.
    pub fn set_page(&mut self, destinations: usize) {
        self.s.page = destinations.max(1);
    }

    /// The peers that have not been sent all of a table yet.
    pub fn unfinished(&self) -> impl Iterator<Item = IpAddr> + '_ {
        (self.s.peers.iter().flatten())
            .filter(|p| !p.leaving && !p.walks.is_empty())
            .map(|p| p.info.addr)
    }

    /// Send `addr` the next page, if there is one.
    pub fn more(&mut self, addr: IpAddr, now: Instant, out: &mut impl Sink) {
        if let Some(id) = self.s.up_id(addr) {
            self.page(id, now, out);
        }
    }

    /// Send peer `id` a table, after those it is being sent.
    pub(crate) fn send_table(&mut self, id: PeerId, walk: Walk, now: Instant, out: &mut impl Sink) {
        let walks = &mut self.s.peer_mut(id).walks;
        // One that has not begun does for both.
        let waits = |w: &Walk| w.family == walk.family && w.why == walk.why && w.at.is_none();
        let busy = !walks.is_empty();
        if busy && walks.iter().skip(1).any(waits) {
            return;
        }
        walks.push(walk);
        self.s.regroup();
        if !busy {
            self.page(id, now, out);
        }
    }

    /// The next page of the first of `id`'s walks. O(destinations of a page).
    fn page(&mut self, id: PeerId, now: Instant, out: &mut impl Sink) {
        let Some(&Walk { family, at, why }) = self.s.peer(id).walks.first() else {
            return;
        };
        let addr = self.s.peer(id).info.addr;
        let now = self.s.tick(now);
        let mut batch = Batch::default();
        if at.is_none() {
            if why == (Why::Again { marked: true }) {
                let family = self.s.peer(id).info.options.edge.outer(family);
                refresh::mark(addr, RouteRefreshMessage::begin(family), out);
            }
            self.settle_held(id, family, now, &mut batch);
        } else {
            self.s.peer_mut(id).pacing.or_default(family).sent_now(now);
        }
        // The page, and whether it is the last.
        let size = self.s.page;
        let (mut last, mut n, mut whole) = (at, 0, true);
        if let Some(table) = self.tables.get(family) {
            for (prefix, _) in table.after(at) {
                if n == size {
                    whole = false;
                    break;
                }
                n += 1;
                last = Some(prefix);
            }
        }
        // First, so that the peer has reached what it is sent here.
        self.s.peer_mut(id).walks[0].at = last;
        let paths = self.s.peer(id).info.path_limit(family).is_some();
        let mut announced = 0;
        if let Some(table) = self.tables.get(family) {
            for (prefix, dest) in table.after(at).take(n) {
                if paths {
                    // RFC 7911 §5 with RFC 2918 §4: every path again, under
                    // the identifiers it has, and those it should not have
                    // withdrawn.
                    (self.s).sync_paths(id, family, prefix, Some(dest), Sync::Full, &mut batch);
                    continue;
                }
                let a = self.s.choose(id, family, prefix, Some(dest));
                announced += isize::from(a.is_some());
                self.s.compare(id, family, prefix, None, a, &mut batch);
            }
        }
        if !paths && why == Why::First {
            // Over a later walk the changes keep the count.
            count(self.s.peer_mut(id), family, announced);
        }
        self.s.send(id, family, batch, out);
        if whole {
            self.finish_walk(id, out);
        }
    }

    /// The first of `id`'s walks is at its end: say so.
    fn finish_walk(&mut self, id: PeerId, out: &mut impl Sink) {
        let walk = self.s.peer_mut(id).walks.remove(0);
        self.s.regroup();
        let info = &self.s.peer(id).info;
        match walk.why {
            Why::Again { marked: true } => {
                let family = info.options.edge.outer(walk.family);
                refresh::mark(info.addr, RouteRefreshMessage::end(family), out);
            }
            // RFC 4724 §4: "once it completes the initial routing update".
            // RFC 4684 §6: for Route Target membership "regardless of whether
            // graceful-restart is enabled".
            Why::First if info.restart.is_some() || walk.family == AddressFamily::ROUTE_TARGET => {
                out.put(match crate::export::end_of_rib(walk.family, info) {
                    Ok(message) => Output::Send {
                        peer: info.addr,
                        messages: vec![message],
                    },
                    Err(error) => Output::EncodeFailed {
                        peer: info.addr,
                        error,
                    },
                });
            }
            Why::First | Why::Again { .. } => {}
        }
    }

    /// What pacing holds back for `id` is overtaken by the walk that begins
    /// `now`, which carries the routes there are: but for what is no longer
    /// exported, which goes.
    fn settle_held(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        now: crate::pacing::Now,
        batch: &mut Batch,
    ) {
        let pacing = self.s.peer_mut(id).pacing.or_default(family);
        for (prefix, h) in pacing.readvertise(now) {
            let Some(has) = h.has else { continue };
            let dest = self.tables.get(family).and_then(|t| t.get(prefix));
            if self.s.choose(id, family, prefix, dest).is_none() {
                batch.withdraw.push(prefix);
            }
            self.s.nexthops.pool.release(has);
        }
    }
}
