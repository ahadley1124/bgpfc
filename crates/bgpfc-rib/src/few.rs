//! Where the routes of a peer are that has few.
//!
//! The table finds the routes to a destination, and not those of a peer: an index of these would
//! take more memory than the routes do. So when a peer goes, all destinations are looked at. That
//! is what it takes for one that has a table, but most peers of a router have no route or a
//! handful, and a look at a million destinations for those is a wait for nothing. As long as a
//! peer has sent no more than [`MOST`] prefixes they are kept, and those alone are looked at
//! when it goes.

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::DecodedUpdate;

use crate::store::PeerId;
use crate::{Leaving, Rib, Sink};

/// How many prefixes are kept for a peer, which are some tens of KiB.
const MOST: usize = 2048;

/// The prefixes that a peer has sent, each once or more often; some may have no route any more.
#[derive(Debug, Default)]
pub(crate) struct Few(Vec<(AddressFamily, Prefix)>);

impl Few {
    /// It sends these as well. Whether they are few yet.
    ///
    /// Time: O(n) amortized, n of them.
    fn note(&mut self, new: impl Iterator<Item = (AddressFamily, Prefix)>) -> bool {
        self.0.extend(new);
        if self.0.len() <= MOST {
            return true;
        }
        // The same ones may have come again and again.
        self.tidy();
        self.0.len() <= MOST / 2
    }

    fn tidy(&mut self) {
        self.0.sort_unstable();
        self.0.dedup();
    }
}

impl Rib {
    /// Note what `update` of the peer `id` announces, while that is little in all.
    ///
    /// Time: O(n), n the routes, and O(1) for a peer that has more.
    pub(crate) fn note_few(&mut self, id: PeerId, update: &DecodedUpdate) {
        let shard = self.shard;
        let kept = &mut self.s.peer_mut(id).few;
        if let Some(few) = kept
            && !few.note(update.announcements().filter(|(_, p)| shard.has(*p)))
        {
            *kept = None;
        }
    }

    /// Remove the routes of the peer `id`, which is gone, if it is known where they are. Whether
    /// there may be more.
    ///
    /// Time: O(n k), n the prefixes that it has sent and k the routes to each, and O(1) if it has
    /// no route.
    pub(crate) fn leave_few(
        &mut self,
        id: PeerId,
        leaving: &mut Leaving,
        out: &mut impl Sink,
    ) -> bool {
        let state = self.s.peer_mut(id);
        let mut left: usize = state.adj_in_count.values().sum();
        if left == 0 {
            return false;
        }
        let Some(mut few) = state.few.take() else {
            return true;
        };
        few.tidy();
        // As with all destinations: first those that the FIB is to have another route for, and
        // then the others.
        for only_best in [true, false] {
            for &(family, prefix) in &few.0 {
                let Some(table) = self.tables.get_mut(family) else {
                    continue;
                };
                let Some(dest) = table.get_mut(prefix) else {
                    continue;
                };
                if only_best && dest.first_peer() != id {
                    continue;
                }
                left = left.saturating_sub(dest.routes_of(id));
                let to = (family, prefix);
                let kept = if only_best {
                    self.s.leave(id, to, dest, leaving, out)
                } else {
                    self.s.leave_ranked(id, to, dest, leaving, out)
                };
                if !kept {
                    table.remove(prefix);
                }
            }
            self.s.tell_all(leaving, out);
            self.s.emit(&mut leaving.batches, out);
        }
        // Whatever else had put routes there.
        left > 0
    }
}
