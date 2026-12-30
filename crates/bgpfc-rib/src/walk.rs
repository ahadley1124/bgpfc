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
//!
//! Export policy that changes, or a validation state that it reads, may make something else of
//! every route for every neighbor. That is a walk too, on which each is told what differs: up to
//! where the walk is, a neighbor has what export makes of the routes now, and after that still
//! what it made of them before ([`Sessions::past`]), whatever changes in between.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use bgpfc_rpki::ValidationSource;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::route_refresh::RouteRefreshMessage;
use bgpfc_wire::types::AddressFamily;

use crate::addpath::Sync;
use crate::export::{Batch, Octets};
use crate::shutdown::Local;
use crate::store::PeerId;
use crate::{Exporting, Output, Rib, Sessions, Sink, count, refresh};

/// A neighbor's way through the table of a family.
#[derive(Clone, Debug)]
pub(crate) struct Walk {
    family: AddressFamily,
    /// The last destination it was sent; `None` before it began.
    at: Option<Prefix>,
    why: Why,
}

#[derive(Clone, Debug)]
enum Why {
    /// The initial update.
    First,
    /// A route refresh, or room for routes held back by a limit: `marked`
    /// with a `BoRR` before and an `EoRR` after it (RFC 7313 §4).
    Again { marked: bool },
    /// Export went by this until now.
    Changed(Before),
}

/// What export went by before a change.
#[derive(Clone)]
pub(crate) struct Before {
    pub(crate) policies: Arc<Local>,
    pub(crate) validation: Arc<dyn ValidationSource>,
}

impl Before {
    /// `by` with the policies and the validation data of before.
    pub(crate) fn instead<'a>(&'a self, by: Exporting<'a>) -> Exporting<'a> {
        Exporting {
            policies: &*self.policies,
            validation: &*self.validation,
            ..by
        }
    }
}

impl fmt::Debug for Before {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Before")
    }
}

impl Why {
    /// Whether one walk does for both, if it has not begun.
    fn is_like(&self, other: &Why) -> bool {
        match (self, other) {
            (Why::First, Why::First) | (Why::Changed(_), Why::Changed(_)) => true,
            (Why::Again { marked: a }, Why::Again { marked: b }) => a == b,
            _ => false,
        }
    }
}

/// Destinations of a page where export has changed: each is judged twice, and none may
/// have anything to send.
const CHANGED: usize = 512;

/// The octets of attributes after which a page is at its end however few its destinations are.
/// Every part of the table sends a page of its own as soon as a peer has room, so that together
/// they are to stay well below what may wait for one, with hundreds of parts too. Most pages
/// have less.
const PAGE_OCTETS: usize = 128 << 10;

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

    pub(crate) fn changed(family: AddressFamily, past: Before) -> Walk {
        Walk {
            family,
            at: None,
            why: Why::Changed(past),
        }
    }
}

impl Sessions {
    /// Whether peer `id` is to know of `prefix` yet: not while its first walk
    /// of the family is on the way there. O(1).
    pub(crate) fn reached(&self, id: PeerId, family: AddressFamily, prefix: Prefix) -> bool {
        !self.awaits_filter(id, family)
            && (self.peer(id).walks.iter())
                .find(|w| w.family == family && matches!(w.why, Why::First))
                .is_none_or(|w| w.at.is_some_and(|at| prefix <= at))
    }

    /// What export goes by for `prefix` to peer `id`, where that is not what is in use: the
    /// first of the changes that the peer has not been told of there.
    ///
    /// Time: O(1), for a peer has no more walks of a family than a few.
    pub(crate) fn past(
        &self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
    ) -> Option<&Before> {
        (self.peer(id).walks.iter())
            .filter(|w| w.family == family && w.at.is_none_or(|at| at < prefix))
            .find_map(|w| match &w.why {
                Why::Changed(past) => Some(past),
                Why::First | Why::Again { .. } => None,
            })
    }
}

impl Sessions {
    /// Whether a page is at its end with `octets` of attributes. O(1).
    pub(crate) fn is_full(&self, octets: usize) -> bool {
        self.page != usize::MAX && octets >= PAGE_OCTETS
    }
}

impl Rib {
    /// Send a table to a peer in pages of `destinations`, or fewer if they have much to say: the
    /// first at once, each further one when [`Rib::more`] says so. All in one until then.
    pub fn set_page(&mut self, destinations: usize) {
        self.s.page = destinations.max(1);
    }

    /// The peers that have not been sent all of a table yet.
    pub fn unfinished(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.walking(false)
    }

    /// The peers that are to be told what a change of export policy, or of what it reads, made of
    /// the routes: that takes a page at a time as well, with little in it to send as a rule.
    pub fn changing(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.walking(true)
    }

    fn walking(&self, for_change: bool) -> impl Iterator<Item = IpAddr> + '_ {
        let first = |p: &crate::PeerState| {
            let first = p.walks.first()?;
            Some(matches!(first.why, Why::Changed(_)))
        };
        let has = |p: &crate::PeerState| !p.walks.is_empty();
        let peers = self.s.those_with(&self.s.some_walk, has);
        peers
            .filter(move |p| !p.leaving && first(p) == Some(for_change))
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
        let at_once = self.s.page == usize::MAX || !matches!(walk.why, Why::Changed(_));
        let walks = &mut self.s.peer_mut(id).walks;
        let waits = |w: &Walk| w.family == walk.family && w.at.is_none();
        let busy = !walks.is_empty();
        // One that has not begun does for both.
        if busy && (walks.iter().skip(1)).any(|w| waits(w) && w.why.is_like(&walk.why)) {
            return;
        }
        // And nobody has been told anything by what was before a change who is only now to be sent
        // the table, or is still to be told of a change before it, all in one then.
        let whole = |w: &Walk| waits(w) && matches!(w.why, Why::First | Why::Changed(_));
        if matches!(walk.why, Why::Changed(_)) && walks.iter().any(whole) {
            return;
        }
        walks.push(walk);
        *self.s.some_walk.get_mut() = true;
        self.s.regroup();
        if !busy && at_once {
            self.page(id, now, out);
        }
    }

    /// Tell each of `peers` that is up, in pages, what differs for it now that export no longer
    /// goes by `past`, paced like any other change.
    pub(crate) fn export_again(
        &mut self,
        past: &Before,
        peers: &[IpAddr],
        now: Instant,
        out: &mut impl Sink,
    ) {
        for addr in peers {
            let Some(id) = self.s.up_id(*addr) else {
                continue;
            };
            for family in self.s.peer(id).info.families.clone() {
                // RFC 4724 §4.1: nothing has been sent while route selection is deferred.
                if self.s.peer(id).info.speaks(family) && !self.s.deferred(family) {
                    self.send_table(id, Walk::changed(family, past.clone()), now, out);
                }
            }
        }
    }

    /// The next page of the first of `id`'s walks. O(destinations of a page).
    fn page(&mut self, id: PeerId, now: Instant, out: &mut impl Sink) {
        let Some(Walk { family, at, why }) = self.s.peer(id).walks.first().cloned() else {
            return;
        };
        let past = match &why {
            Why::Changed(past) => Some(past),
            Why::First | Why::Again { .. } => None,
        };
        let addr = self.s.peer(id).info.addr;
        let now = self.s.tick(now);
        let mut batch = Batch::default();
        if past.is_some() {
            // It says nothing of the routes that are as they were.
        } else if at.is_none() {
            if matches!(why, Why::Again { marked: true }) {
                let family = self.s.peer(id).info.options.edge.outer(family);
                refresh::mark(addr, RouteRefreshMessage::begin(family), out);
            }
            (self.s.peer_mut(id).pacing.or_default(family)).readvertise(now);
        } else {
            self.s.peer_mut(id).pacing.or_default(family).sent_now(now);
        }
        // The page, and whether it is the last.
        let size = match past {
            Some(_) if self.s.page != usize::MAX => self.s.page.min(CHANGED),
            _ => self.s.page,
        };
        let (last, n, mut whole) = self.next_page(family, at, size);
        // First, so that the peer has reached what it is sent here.
        self.s.peer_mut(id).walks[0].at = last;
        let paths = self.s.peer(id).info.path_limit(family).is_some();
        let (mut announced, mut octets, mut done) = (0, Octets::default(), at);
        if let Some(table) = self.tables.get(family) {
            for (prefix, dest) in table.after(at).take(n) {
                if self.s.is_full(octets.of(&batch)) {
                    self.s.peer_mut(id).walks[0].at = done;
                    whole = false;
                    break;
                }
                done = Some(prefix);
                if paths {
                    // RFC 7911 §5 with RFC 2918 §4: every path again, under
                    // the identifiers it has, and those it should not have
                    // withdrawn. What the peer has been sent is kept, which is what a change
                    // is found by.
                    let sync = past.map_or(Sync::Full, |_| Sync::Change);
                    (self.s).sync_paths(id, family, prefix, Some(dest), sync, &mut batch);
                    continue;
                }
                if let Some(past) = past {
                    let best = self.s.best(dest);
                    let before = past.instead(self.s.exporting());
                    let before = self
                        .s
                        .exported_by(before, family, prefix, best.as_ref(), id);
                    let by = self.s.exporting();
                    let after = self.s.exported(by, family, prefix, best.as_ref(), id);
                    let what = (before, after);
                    (self.s).offer(id, (family, prefix), what, Some(dest), &mut batch);
                    continue;
                }
                let a = self.s.choose(id, family, prefix, Some(dest));
                announced += isize::from(a.is_some());
                // What pacing holds back is overtaken here, and the peer has what this says.
                let pacing = self.s.peer_mut(id).pacing.get_mut(family);
                if let Some(held) = pacing.and_then(|p| p.take_held(prefix)) {
                    let more = isize::from(a.is_some()) - isize::from(held.had());
                    if a.is_none() && held.had() {
                        batch.withdraw.push(prefix);
                    }
                    if !matches!(why, Why::First) {
                        count(self.s.peer_mut(id), family, more);
                    }
                    if let Some(has) = held.into_set() {
                        self.s.nexthops.pool.drop_held(has);
                    }
                }
                self.s.compare(id, family, prefix, None, a, &mut batch);
            }
        }
        if !paths && matches!(why, Why::First) {
            // Over a later walk the changes keep the count.
            count(self.s.peer_mut(id), family, announced);
        }
        self.s.send(id, family, batch, out);
        if whole {
            self.finish_walk(id, out);
        }
    }

    /// The page of `size` destinations after `at`: the last of them, how many there are, and
    /// whether the table has no more.
    fn next_page(
        &self,
        family: AddressFamily,
        at: Option<Prefix>,
        size: usize,
    ) -> (Option<Prefix>, usize, bool) {
        let (mut last, mut n) = (at, 0);
        if let Some(table) = self.tables.get(family) {
            for (prefix, _) in table.after(at) {
                if n == size {
                    return (last, n, false);
                }
                n += 1;
                last = Some(prefix);
            }
        }
        (last, n, true)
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
            Why::First | Why::Again { .. } | Why::Changed(_) => {}
        }
    }
}
