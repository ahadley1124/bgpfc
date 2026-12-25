//! A route server for an internet exchange: it passes the routes of its
//! clients on to each other and is on none of the paths itself.
//!
//! Implements: RFC 7947 §2.2 (what a client is sent is what another client
//! sent: `NEXT_HOP`, `AS_PATH`, `MULTI_EXIT_DISC` and the communities, see
//! [`crate::export::rewrite`]) and §2.3 (path hiding).
//!
//! With one best route for all, a client that policy keeps from it would not
//! learn that there is another, which §2.3.1 calls path hiding. So a client is
//! sent the best of the routes that export lets through to it, "the per-client
//! best path calculation" of §2.3.2.1, and as that suggests what differs from
//! the one Loc-RIB is all that is kept for it ([`Instead`]): for most
//! destinations nothing.

use std::sync::Arc;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::attr_set::AttrSet;
use crate::peer::PathLimit;
use crate::store::{Destination, PeerId, PrefixMap, Route};
use crate::{Batches, Exported, Exporting, Sessions};

/// What a client was last decided to be sent of a destination whose best route
/// export keeps from it, before the session rewrite.
pub(crate) type Instead = PrefixMap<Arc<AttrSet>>;

impl Sessions {
    /// Whether what `id` is sent may be another route than the best.
    pub(crate) fn serves(&self, id: PeerId) -> bool {
        self.peer(id).info.options.is_client()
    }

    fn instead(&self, id: PeerId, family: AddressFamily, prefix: Prefix) -> Option<&Arc<AttrSet>> {
        self.peer(id).instead.get(family)?.get(prefix)
    }

    /// What peer `id` was last decided to be sent of `prefix`, whose best route
    /// is `best`.
    pub(crate) fn told(
        &self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
        best: Option<&Route>,
    ) -> Option<Exported> {
        match self.instead(id, family, prefix) {
            Some(a) => Some(Exported::Own(Arc::clone(a))),
            None => self.exported(self.exporting(), family, prefix, best, id),
        }
    }

    /// What peer `id` is to be sent of `prefix` now: what export makes of the
    /// best route, or for a client of the best that is not kept from it.
    ///
    /// Time: O(1), or O(k) for a client that the best route is kept from, k the
    /// routes to the destination.
    pub(crate) fn choose(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
        dest: Option<&Destination>,
    ) -> Option<Exported> {
        let best = dest.and_then(Destination::best);
        let after = self.exported(self.exporting(), family, prefix, best, id);
        if !self.serves(id) {
            return after;
        }
        let (was, after) = self.choose_instead(id, (family, prefix), after, dest);
        if let Some(was) = was {
            self.cx.interner.release(was);
        }
        after
    }

    /// For a client that export gives `after` of the best route, if anything:
    /// what it is sent instead until now, for the caller to release, and what it
    /// is to be sent.
    pub(crate) fn choose_instead(
        &mut self,
        id: PeerId,
        (family, prefix): (AddressFamily, Prefix),
        after: Option<Exported>,
        dest: Option<&Destination>,
    ) -> (Option<Arc<AttrSet>>, Option<Exported>) {
        let other = match after {
            Some(_) => None,
            None => (self.choose_paths(id, family, prefix, dest, PathLimit::Best(1)))
                .first()
                .map(|e| e.intern(&mut self.cx.interner)),
        };
        let kept = &mut self.peer_mut(id).instead;
        let was = match &other {
            Some(a) => kept.or_default(family).insert(prefix, Arc::clone(a)),
            None => kept.get_mut(family).and_then(|m| m.remove(prefix)),
        };
        (was, after.or(other.map(Exported::Own)))
    }

    /// Phase 3 for the clients, after any change to the routes of `prefix`, not
    /// only to the best, which went from `old` to `new`.
    pub(crate) fn serve_clients(
        &mut self,
        family: AddressFamily,
        prefix: Prefix,
        (old, new): (Option<&Route>, Option<&Route>),
        dest: Option<&Destination>,
        batches: &mut Batches,
    ) {
        for i in 0..self.peers.len() {
            let Some(to) = &self.peers[i] else {
                continue;
            };
            let client = to.info.options.is_client();
            if !client
                || to.leaving
                || !to.info.speaks(family)
                || to.info.path_limit(family).is_some()
            {
                continue;
            }
            // invariant: fewer than 2^32 peers.
            let id = PeerId(u32::try_from(i).unwrap());
            let before = Exporting {
                past: true,
                validation: (self.validated_by.as_deref()).unwrap_or(&*self.cx.validation),
                ..self.exporting()
            };
            let before = self.exported(before, family, prefix, old, id);
            let after = self.exported(self.exporting(), family, prefix, new, id);
            let batch = batches.get(id, family);
            self.offer(id, (family, prefix), (before, after), dest, batch);
        }
    }
}
