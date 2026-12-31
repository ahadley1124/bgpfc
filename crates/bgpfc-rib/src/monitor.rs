//! What a BGP monitoring station is told of the RIB (RFC 7854): which
//! routes changed, noted while an input is handled and read once it is, so
//! that what is read is the state after it (RFC 7854 §5: "it is acceptable
//! that the router generate the final state of that prefix"), and the
//! tables a page at a time.
//!
//! Implements the RIB's part of RFC 7854 §5 (the Adj-RIBs-In after import
//! policy), RFC 9069 §5 (the Loc-RIB) and RFC 8671 §5.1 (what a peer was
//! sent).

use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, PathId};

use crate::attr_set::AttrSet;
use crate::pool::{AttrPool, Packed};
use crate::store::{Dest, PeerId, Route};
use crate::{Exported, Held, PeerInfo, Rib, RouteRef, Scratch};

/// Which changes are to be noted ([`Rib::watch`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Watch {
    /// Those of the Adj-RIBs-In, as import policy left them.
    pub adj_ribs_in: bool,
    /// Those of the Loc-RIB.
    pub loc_rib: bool,
}

/// A route that changed, as it is now ([`Rib::changes`]).
#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    /// In the Adj-RIB-In of a peer.
    AdjRibIn {
        /// The peer.
        peer: &'a PeerInfo,
        /// Its family.
        family: AddressFamily,
        /// The destination.
        prefix: Prefix,
        /// The Path Identifier it came with (RFC 7911 §3), for a family the
        /// peer sends them for.
        path_id: Option<PathId>,
        /// Its attributes as import policy left them; `None` if there is no
        /// such route after import policy.
        attrs: Option<&'a Arc<AttrSet>>,
        /// The RIB removed it although the peer neither withdrew nor
        /// replaced it: a stale route (RFC 4724 §4.2, RFC 7313 §4), or one
        /// of a disabled family (RFC 4760 §7). It is no longer in the
        /// Adj-RIB-In before policy either.
        removed: bool,
    },
    /// In the Loc-RIB.
    LocRib {
        /// Its family.
        family: AddressFamily,
        /// The destination.
        prefix: Prefix,
        /// The attributes of the route chosen, if one is.
        attrs: Option<&'a Arc<AttrSet>>,
    },
}

/// A route of an Adj-RIB-In that changed: the key to find it with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Touched {
    peer: PeerId,
    family: AddressFamily,
    prefix: Prefix,
    path: u32,
    /// See [`Change::AdjRibIn`]; `false` sorts first.
    removed: bool,
}

/// A page of what a peer was sent ([`Rib::adj_rib_out_after`]).
#[derive(Clone, Debug, Default)]
pub struct Page {
    /// The routes, in prefix order, each with the Path Identifier it was
    /// sent with (RFC 7911 §5) if it has one, and its attributes as the
    /// export policy left them.
    pub routes: Vec<(Prefix, Option<PathId>, Arc<AttrSet>)>,
    /// Where the next page goes on; `None` after the last.
    pub next: Option<Prefix>,
}

/// The attributes `route` has after import policy; `None` for one policy, or
/// what the operator configured beside it, keeps from being used. A next hop
/// that does not resolve is no matter of policy: RFC 4271 §9.1.2 leaves such
/// a route out of Phase 2, "prior to the application of route selection"
/// (RFC 7854 §2) it is there.
fn post_policy(route: &Route) -> Option<&Arc<AttrSet>> {
    usable(route.held).then_some(&route.attrs)
}

fn usable(held: Option<Held>) -> bool {
    matches!(
        held,
        None | Some(Held::NextHop | Held::OffLink | Held::Damped | Held::Flow)
    )
}

impl RouteRef<'_> {
    /// Its attributes after import policy; `None` if policy, or the
    /// operator's enforcement of what validation says, keeps it from being
    /// used.
    #[must_use]
    pub fn post_policy(&self) -> Option<&Arc<AttrSet>> {
        usable(self.held).then_some(self.attrs)
    }
}

/// What `route` looks like after policy, to compare it with later.
pub(crate) fn look(pool: &AttrPool, route: &Packed) -> Option<Arc<AttrSet>> {
    usable(route.held()).then(|| Arc::clone(pool.attrs(route)))
}

impl Scratch {
    /// The route of `peer` to `prefix` with Path Identifier `path` went from
    /// `before` to `after`: note it if it looks different after policy.
    pub(crate) fn touch(
        &mut self,
        (peer, path): (PeerId, u32),
        (family, prefix): (AddressFamily, Prefix),
        before: Option<&Route>,
        after: Option<&Route>,
    ) {
        if self.touched.is_none() && self.timed.is_none() {
            return;
        }
        let (a, b) = (
            before.and_then(post_policy).map(Arc::as_ptr),
            after.and_then(post_policy).map(Arc::as_ptr),
        );
        if a != b {
            self.note_touched((peer, path), (family, prefix), false);
            if after.is_some() {
                self.note_timed((peer, path), (family, prefix));
            }
        }
    }

    /// Note that a route looks different from now on, if somebody wants to know when.
    ///
    /// Time: O(1).
    pub(crate) fn note_timed(&mut self, from: (PeerId, u32), to: (AddressFamily, Prefix)) {
        if let Some(t) = &mut self.timed {
            t.push((from, to));
        }
    }

    /// Note a route whatever it looks like.
    pub(crate) fn note_touched(
        &mut self,
        (peer, path): (PeerId, u32),
        (family, prefix): (AddressFamily, Prefix),
        removed: bool,
    ) {
        if let Some(t) = &mut self.touched {
            t.push(Touched {
                peer,
                family,
                prefix,
                path,
                removed,
            });
        }
    }
}

impl Rib {
    /// Note the changes of what `watch` names from here on, for
    /// [`Rib::changes`] to report. Nothing is noted at first, and noting
    /// nothing costs nothing.
    pub fn watch(&mut self, watch: Watch) {
        let keep = |on: bool, noted: bool| (on, on && noted);
        match keep(
            watch.adj_ribs_in,
            self.scratch.get_or_insert_default().touched.is_some(),
        ) {
            (false, _) => self.scratch.get_or_insert_default().touched = None,
            (true, false) => self.scratch.get_or_insert_default().touched = Some(Vec::new()),
            (true, true) => {}
        }
        match keep(watch.loc_rib, self.s.chosen.is_some()) {
            (false, _) => self.s.chosen = None,
            (true, false) => self.s.chosen = Some(Vec::new()),
            (true, true) => {}
        }
    }

    /// Hand `each` the routes that changed since the last call, once each
    /// and as they are now, and forget them. To be called after every input.
    /// A peer whose session ended is left out: that says its routes are
    /// gone. So is the Loc-RIB of a family whose route selection is
    /// deferred, until [`Output::SelectionDone`](crate::Output) says that
    /// all of it is new.
    pub fn changes(&mut self, mut each: impl FnMut(Change<'_>)) {
        if let Some(mut touched) = self
            .scratch
            .get_or_insert_default()
            .touched
            .take_if(|t| !t.is_empty())
        {
            touched.sort_unstable();
            // Of one noted twice the last says whether it was removed.
            touched.dedup_by(|next, kept| {
                let same = (next.peer, next.family, next.prefix, next.path)
                    == (kept.peer, kept.family, kept.prefix, kept.path);
                if same {
                    kept.removed |= next.removed;
                }
                same
            });
            for t in &touched {
                let Some(state) = self.s.peers.get(t.peer.index()).and_then(Option::as_ref) else {
                    continue;
                };
                // Not learned from anyone: it shows in the Loc-RIB alone.
                if crate::LocalSource::of(state.info.addr).is_some() {
                    continue;
                }
                let route = self
                    .tables
                    .get(t.family)
                    .and_then(|table| table.get(t.prefix))
                    .and_then(|dest| {
                        Some(
                            self.s
                                .pool()
                                .open(dest.route(dest.position(t.peer, t.path)?)),
                        )
                    });
                each(Change::AdjRibIn {
                    peer: &state.info,
                    family: t.family,
                    prefix: t.prefix,
                    path_id: state
                        .info
                        .add_path_receive
                        .contains(&t.family)
                        .then_some(PathId(t.path)),
                    attrs: route.as_ref().and_then(post_policy),
                    removed: t.removed && route.is_none(),
                });
            }
            touched.clear();
            touched.shrink_to(Scratch::KEEP);
            self.scratch.get_or_insert_default().touched = Some(touched);
        }
        if let Some(mut chosen) = self.s.chosen.take_if(|c| !c.is_empty()) {
            chosen.sort_unstable();
            chosen.dedup();
            for &(family, prefix) in &chosen {
                each(Change::LocRib {
                    family,
                    prefix,
                    attrs: self
                        .tables
                        .get(family)
                        .and_then(|table| table.get(prefix))
                        .and_then(Dest::best)
                        .map(|r| self.s.pool().attrs(r)),
                });
            }
            chosen.clear();
            chosen.shrink_to(Scratch::KEEP);
            self.s.chosen = Some(chosen);
        }
    }

    /// Whether route selection for `family` is deferred (RFC 4724 §4.1):
    /// there is no Loc-RIB of it yet, and no peer was sent anything.
    #[must_use]
    pub fn selection_deferred(&self, family: AddressFamily) -> bool {
        self.s.deferred(family)
    }

    /// What `addr` was sent of `family`, as [`Rib::adj_rib_out`] and
    /// [`Rib::sent_paths`] say, for the destinations after `from`: a page
    /// that looked at `scan` of them.
    #[must_use]
    pub fn adj_rib_out_after(
        &self,
        addr: IpAddr,
        family: AddressFamily,
        from: Option<Prefix>,
        scan: usize,
    ) -> Page {
        let mut page = Page::default();
        let Some(id) = self.s.up_id(addr).filter(|_| !self.s.deferred(family)) else {
            return page;
        };
        let state = self.s.peer(id);
        if !state.info.speaks(family) {
            return page;
        }
        let mut seen = 0;
        let mut last = None;
        if state.info.path_limit(family).is_some() {
            for (prefix, list) in state
                .sent
                .get(family)
                .into_iter()
                .flat_map(|s| s.after(from))
            {
                if seen == scan {
                    page.next = last;
                    break;
                }
                (seen, last) = (seen + 1, Some(prefix));
                page.routes.extend(
                    self.s
                        .lists
                        .get(*list)
                        .iter()
                        .map(|p| (prefix, Some(PathId(p.tx)), Arc::clone(&p.attrs))),
                );
            }
            page.routes.sort_by_key(|(prefix, id, _)| (*prefix, *id));
            return page;
        }
        let pacing = state.pacing.get(family);
        for (prefix, dest) in self
            .tables
            .get(family)
            .into_iter()
            .flat_map(|t| t.after(from))
        {
            if seen == scan {
                page.next = last;
                break;
            }
            (seen, last) = (seen + 1, Some(prefix));
            // A destination held back that has no route left was withdrawn
            // at once, so none is missed by going through the table.
            let has = match pacing.and_then(|p| p.held(prefix)) {
                Some(held) => held.set().map(|n| Arc::clone(self.s.pool().held(n))),
                None => match self.s.told(id, family, prefix, self.s.best(dest).as_ref()) {
                    Some(Exported::Own(a) | Exported::Changed(a)) => Some(a),
                    None => None,
                },
            };
            if let Some(attrs) = has {
                page.routes.push((prefix, None, attrs));
            }
        }
        page
    }
}
