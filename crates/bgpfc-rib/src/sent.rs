//! What peers have been sent of each prefix, where that is several paths (RFC 7911): once for all
//! that have been sent the same.
//!
//! Peers that take several paths, such as the clients of one route reflector, are sent the same
//! ones of nearly every prefix, but for their own routes. A list of them takes some 90 octets with
//! two paths, and there is one for each prefix and peer; so a peer has the number of its list, in
//! nine octets with the prefix, and the list says how many have it ([`Lists`]).
//!
//! Nothing is looked for in all the lists: that would take an index as large as they are. The
//! list of a prefix is compared with those that a few other peers have of it
//! ([`Sessions::near`]), of which the first is mostly the same.

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::Sessions;
use crate::addpath::SentPath;
use crate::pool::AttrPool;
use crate::prefix_map::PrefixMap;
use crate::store::PeerId;

/// The number of a list, in four octets that need not be aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListId([u8; 4]);

/// What a peer has been sent of each prefix of one family.
pub(crate) type Sent = PrefixMap<ListId>;

/// How many there are. Peers of two or three kinds may take turns.
const NEAR: usize = 4;

/// Lists that are allocated together: all of them never move.
const PAGE: usize = 256;

#[derive(Debug, Default)]
struct List {
    /// In the order of their identifiers; none if the list is free.
    paths: Box<[SentPath]>,
    /// How many peers have it.
    peers: u32,
}

/// The lists of all peers.
#[derive(Debug, Default)]
pub(crate) struct Lists {
    pages: Vec<Box<[List]>>,
    free: Vec<ListId>,
}

impl ListId {
    fn of(n: usize) -> ListId {
        // invariant: fewer than 2^32 lists fit in memory.
        ListId(u32::try_from(n).unwrap().to_ne_bytes())
    }

    fn place(self) -> (usize, usize) {
        // invariant: as in `of`.
        let n = usize::try_from(u32::from_ne_bytes(self.0)).unwrap();
        (n / PAGE, n % PAGE)
    }
}

impl Lists {
    /// The paths of a list.
    ///
    /// Time: O(1).
    pub(crate) fn get(&self, id: ListId) -> &[SentPath] {
        let (page, at) = id.place();
        &self.pages[page][at].paths
    }

    /// One more peer has the list `id`: its paths.
    ///
    /// Time: O(1).
    pub(crate) fn share(&mut self, id: ListId) -> &[SentPath] {
        let (page, at) = id.place();
        let list = &mut self.pages[page][at];
        list.peers += 1;
        &list.paths
    }

    /// The list `id` of a peer that is to have another: its paths, to be changed.
    ///
    /// Time: O(p), p the paths.
    pub(crate) fn take(&mut self, id: ListId) -> Vec<SentPath> {
        let (page, at) = id.place();
        let list = &mut self.pages[page][at];
        list.peers -= 1;
        if list.peers > 0 {
            return list.paths.to_vec();
        }
        let paths = std::mem::take(&mut list.paths);
        self.free.push(id);
        paths.into_vec()
    }

    /// Have a peer have `paths`, some in the order of their identifiers: the list `same`, which
    /// has the same, or a new one.
    ///
    /// Time: O(p), p the paths.
    fn put(&mut self, paths: Vec<SentPath>, same: Option<ListId>, pool: &mut AttrPool) -> ListId {
        if let Some(id) = same {
            let (page, at) = id.place();
            self.pages[page][at].peers += 1;
            for p in paths {
                pool.release(p.attrs);
            }
            return id;
        }
        let id = self.free.pop().unwrap_or_else(|| {
            let first = self.pages.len() * PAGE;
            self.pages
                .push((0..PAGE).map(|_| List::default()).collect());
            // The lowest is taken first.
            self.free
                .extend((first + 1..first + PAGE).rev().map(ListId::of));
            ListId::of(first)
        });
        let (page, at) = id.place();
        self.pages[page][at] = List {
            paths: paths.into_boxed_slice(),
            peers: 1,
        };
        id
    }

    /// A peer no longer has the list `id`.
    ///
    /// Time: O(p), p the paths.
    pub(crate) fn drop(&mut self, id: ListId, pool: &mut AttrPool) {
        let (page, at) = id.place();
        let list = &mut self.pages[page][at];
        list.peers -= 1;
        if list.peers == 0 {
            for p in std::mem::take(&mut list.paths) {
                pool.release(p.attrs);
            }
            self.free.push(id);
        }
        if self.free.len() == self.pages.len() * PAGE {
            // Nobody has any.
            *self = Lists::default();
        }
    }

    /// How many there are.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pages.len() * PAGE - self.free.len()
    }

    /// How many peers have lists, each as often as it has one.
    #[cfg(test)]
    pub(crate) fn shares(&self) -> usize {
        let all = self.pages.iter().flatten();
        all.map(|l| usize::try_from(l.peers).unwrap()).sum()
    }
}

impl Sessions {
    /// The peer `id` is sent several paths from now on.
    pub(crate) fn add_sender(&mut self, id: PeerId) {
        if let Err(at) = self.senders.binary_search(&id) {
            self.senders.insert(at, id);
        }
    }

    /// The peer `id` is sent none any more.
    pub(crate) fn remove_sender(&mut self, id: PeerId) {
        if let Ok(at) = self.senders.binary_search(&id) {
            self.senders.remove(at);
        }
    }

    /// The list that the `n`th peer before `id` has of `prefix`: a change goes to one after the
    /// other, so that they have it already.
    ///
    /// Time: O(log s), s the peers that are sent several paths.
    pub(crate) fn near(
        &self,
        id: PeerId,
        n: usize,
        (family, prefix): (AddressFamily, Prefix),
    ) -> Option<ListId> {
        let all = self.senders.len();
        let at = self.senders.binary_search(&id).ok()?;
        // Those before it, and from the first on the last ones.
        let other = (n + 1 < all).then(|| self.senders[(at + all - 1 - n) % all])?;
        let peer = self.peers[other.index()].as_ref()?;
        peer.sent.get(family)?.get(prefix).copied()
    }

    /// The peer `id`, which has nothing of `prefix` noted, has been sent `paths`, some; `first` is
    /// the first list [`near`](Self::near).
    ///
    /// Time: O(p log p + log s), p the paths, s the peers that are sent several.
    pub(crate) fn has_been_sent(
        &mut self,
        id: PeerId,
        of: (AddressFamily, Prefix),
        mut paths: Vec<SentPath>,
        first: Option<ListId>,
    ) {
        paths.sort_unstable_by_key(|p| p.tx);
        let others = (1..NEAR).filter_map(|n| self.near(id, n, of));
        let mut near = first.into_iter().chain(others);
        let same = near.find(|list| self.lists.get(*list) == paths);
        let list = (self.lists).put(paths, same, &mut self.nexthops.pool);
        self.peer_mut(id).sent.or_default(of.0).insert(of.1, list);
    }
}
