//! Where the routes of a peer are that has few.
//!
//! The table finds the routes to a destination, and not those of a peer: an index of these would
//! take more memory than the routes do. So when a peer goes, all destinations are looked at. That
//! is what it takes for one that has a table, but most peers of a router have no route or a
//! handful, and a look at a million destinations for those is a wait for nothing. As long as a
//! peer has sent no more than one prefix for [`SHARE`] in the table, or than [`LEAST`], they are kept,
//! and those alone are looked at when it goes. So no peer that goes has more than as many
//! destinations looked at for each of its routes, and what is kept is little beside the table.

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::DecodedUpdate;

use crate::store::{DestMut, PeerId};
use crate::{Leaving, Rib, Sink};

/// How many prefixes are kept for a peer however small the table is: some tens of KiB.
const LEAST: usize = 2048;

/// For how many destinations in the table one more is kept.
const SHARE: usize = 128;

/// The prefixes that a peer has sent, each once or more often; some may have no route any more.
#[derive(Debug, Default)]
pub(crate) struct Few(Vec<(AddressFamily, Prefix)>);

impl Few {
    /// It sends these as well. Whether they are few yet, which is no more than `most`.
    ///
    /// Time: O(n) amortized, n of them.
    fn note(&mut self, new: impl Iterator<Item = (AddressFamily, Prefix)>, most: usize) -> bool {
        self.0.extend(new);
        if self.0.len() <= most {
            return true;
        }
        // The same ones may have come again and again.
        self.tidy();
        self.0.len() <= most / 2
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
        if self.s.peer(id).few.is_none() {
            return;
        }
        let (v4, others) = self.destinations_held();
        let most = LEAST.max((v4 + others) / SHARE);
        let shard = self.shard;
        let kept = &mut self.s.peer_mut(id).few;
        let new = update.announcements().filter(|(_, p)| shard.has(*p));
        if kept.as_mut().is_some_and(|few| !few.note(new, most)) {
            *kept = None;
        }
    }

    /// Have `each` done to the destinations of `family` that `id` has a route to, if it is known
    /// where they are, or else to all there are. It says how many routes of the peer there were.
    ///
    /// Time: O(n), n the prefixes that it has sent, or else the destinations; O(1) if it has no
    /// route.
    pub(crate) fn for_routes_of(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        mut each: impl FnMut(&mut DestMut<'_>) -> usize,
    ) -> usize {
        let state = self.s.peer_mut(id);
        let there = state.adj_in_count.get(family).copied().unwrap_or(0);
        let Some(table) = self.tables.get_mut(family).filter(|_| there > 0) else {
            return 0;
        };
        let mut found = 0;
        if let Some(few) = &mut state.few {
            few.tidy();
            for (_, prefix) in few.0.iter().filter(|(f, _)| *f == family) {
                if let Some(mut dest) = table.get_mut(*prefix) {
                    found += each(&mut dest);
                }
            }
            if found >= there {
                return found;
            }
            // Something else has put routes there.
            found = 0;
        }
        table.for_each_mut(|dest| found += each(dest));
        found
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
                let Some(mut dest) = table.get_mut(prefix) else {
                    continue;
                };
                if only_best && dest.first_peer() != id {
                    continue;
                }
                left = left.saturating_sub(dest.routes_of(id));
                let to = (family, prefix);
                let kept = if only_best {
                    self.s.leave(id, to, &mut dest, leaving, out)
                } else {
                    self.s.leave_ranked(id, to, &mut dest, leaving, out)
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
