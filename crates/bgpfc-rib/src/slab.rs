//! Where the routes of the destinations with several are: slices of one length side by side in
//! pages, so that each takes its octets and no more. From the C library each would have 8 octets
//! of its own beside it and be rounded up to 16, and lie between other things, which keep the
//! system from getting back what routes that are gone leave.
//!
//! A [`Slice`] is a number, so to drop one does not give its room back. Only
//! [`Slab::free`] does, and only the tables of `store.rs` have any: what becomes of a
//! destination is up to them.

use crate::store::Member;

/// How many octets a page has at the most, but for one slice that is longer. The C library adds 8.
const PAGE: usize = 8184;

/// Each new page for a length has room for a quarter as many slices as there are already, so
/// that a small table takes little.
const MORE: usize = 4;

/// The low bits of a slice's number are where in its page it begins, the others which page
/// that is.
const BITS: u32 = 10;

const _: () = assert!(PAGE / 8 < 1 << BITS);

/// No page.
const NO_PAGE: u32 = u32::MAX;

/// No free slice in a page.
const FULL: u16 = u16::MAX;

/// Some routes in a [`Slab`], which is to have it back ([`Slab::free`]).
#[derive(Debug)]
#[must_use = "its room is not given back by itself"]
pub(crate) struct Slice {
    at: u32,
    /// In the low 8 bits for how many routes more there is room, above them how many there are.
    size: u32,
}

impl Slice {
    /// How many routes there are.
    ///
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        index(self.size >> 8)
    }

    /// For how many more there is room.
    fn spare(&self) -> usize {
        index(self.size & 0xff)
    }

    /// For how many there is room.
    ///
    /// Time: O(1).
    pub(crate) fn room(&self) -> usize {
        self.len() + self.spare()
    }

    /// Say that there are `len` routes of the `room` there is room for.
    fn set_len(&mut self, len: usize, room: usize) {
        assert!(
            len < 1 << 24,
            "invariant: fewer than 2^24 routes to a destination"
        );
        self.size = number(len) << 8 | number(room - len);
    }

    /// Its page, where it begins there and how much room it has, once there is no such slice
    /// any more.
    fn into_parts(self) -> (usize, usize, usize) {
        (self.page(), self.start(), self.room())
    }

    fn page(&self) -> usize {
        index(self.at >> BITS)
    }

    fn start(&self) -> usize {
        index(self.at & ((1 << BITS) - 1))
    }
}

/// `n` as the index of something.
fn index(n: u32) -> usize {
    // invariant: Linux has no smaller addresses.
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// The index `n` of a page or a length, as slices have it.
fn number(n: usize) -> u32 {
    // invariant: four million pages of 8 KiB, or routes to one destination, are more than fit
    // into the memory of a machine that runs a router.
    u32::try_from(n).expect("invariant: fewer than 2^22 pages")
}

/// Some slices of one length.
#[derive(Debug)]
struct Page<M> {
    /// The routes, and nothing at all in a page that is none.
    slots: Box<[M]>,
    /// How long its slices are.
    len: u32,
    /// How many slices are in use.
    used: u16,
    /// Where the first free one begins, which has where the next does; [`FULL`] at the end.
    free: u16,
    /// The pages before and after it in the list of those with free slices of its length
    /// ([`Lane`]). Of a page that is none, the next one that is none.
    prev: u32,
    next: u32,
    /// Its slices are on their way to other pages ([`Slab::tidy`]): it is in no list.
    leaving: bool,
}

/// The pages of one length.
#[derive(Clone, Copy, Debug)]
struct Lane {
    /// The first of those with free slices.
    open: u32,
    /// How many slices are in use.
    used: u32,
}

/// Slices of routes that are held as `M`.
#[derive(Debug)]
pub(crate) struct Slab<M> {
    pages: Vec<Page<M>>,
    /// The first page that is none.
    spare: u32,
    /// By length.
    lanes: Vec<Lane>,
    /// How many slots are in slices that are in use, routes in them or not, and in all pages.
    used: usize,
    held: usize,
}

impl<M> Default for Slab<M> {
    fn default() -> Slab<M> {
        Slab {
            pages: Vec::new(),
            spare: NO_PAGE,
            lanes: Vec::new(),
            used: 0,
            held: 0,
        }
    }
}

impl<M: Member> Slab<M> {
    /// Time: O(1).
    pub(crate) fn get(&self, s: &Slice) -> &[M] {
        &self.pages[s.page()].slots[s.start()..][..s.len()]
    }

    /// Time: O(1).
    pub(crate) fn get_mut(&mut self, s: &Slice) -> &mut [M] {
        &mut self.pages[s.page()].slots[s.start()..][..s.len()]
    }

    /// Have the `len` routes `all`.
    ///
    /// Time: O(k), k of them.
    pub(crate) fn put(&mut self, len: usize, all: impl IntoIterator<Item = M>) -> Slice {
        let s = self.take(len);
        for (slot, new) in self.get_mut(&s).iter_mut().zip(all) {
            *slot = new;
        }
        s
    }

    /// Have `new` before the route at `i` of `s`.
    ///
    /// Time: O(k), k its routes.
    pub(crate) fn insert(&mut self, s: &mut Slice, i: usize, new: M) {
        let (len, room) = (s.len(), s.room());
        if room > len {
            let start = s.start();
            let behind = &mut self.pages[s.page()].slots[start + i..=start + len];
            behind.rotate_right(1);
            behind[0] = new;
            return s.set_len(len + 1, room);
        }
        let to = self.take(len + 1);
        let (old, slots) = self.both(s, &to);
        slots[i] = new;
        let (before, behind) = slots.split_at_mut(i);
        for (from, to) in old
            .iter_mut()
            .zip(before.iter_mut().chain(&mut behind[1..]))
        {
            std::mem::swap(from, to);
        }
        self.free(std::mem::replace(s, to));
    }

    /// Take the route at `i` out of `s`, which has others. Its room stays until a quarter of it is
    /// empty, or that of two routes: a neighbor that goes often comes back, and that of all
    /// destinations at once would for a while take the room of both.
    ///
    /// Time: O(k), k its routes.
    pub(crate) fn remove(&mut self, s: &mut Slice, i: usize) -> M {
        let (len, room) = (s.len(), s.room());
        if room - len < (room / 4).clamp(1, 0xff) {
            let behind = &mut self.get_mut(s)[i..];
            behind.rotate_left(1);
            let gone = std::mem::replace(&mut behind[len - 1 - i], M::NOTHING);
            s.set_len(len - 1, room);
            return gone;
        }
        let to = self.take(len - 1);
        let (old, slots) = self.both(s, &to);
        let gone = std::mem::replace(&mut old[i], M::NOTHING);
        let (before, behind) = old.split_at_mut(i);
        for (from, to) in before.iter_mut().chain(&mut behind[1..]).zip(slots) {
            std::mem::swap(from, to);
        }
        self.free(std::mem::replace(s, to));
        gone
    }

    /// Give back the room of `s`, whose routes are gone.
    ///
    /// Time: O(1).
    pub(crate) fn free(&mut self, s: Slice) {
        let (at, start, len) = s.into_parts();
        let page = &mut self.pages[at];
        let was_full = page.free == FULL;
        page.slots[start] = M::hole(page.free);
        // invariant: as many bits as that has.
        page.free = u16::try_from(start).unwrap_or(FULL);
        page.used -= 1;
        let (empty, leaving) = (page.used == 0, page.leaving);
        self.lanes[len].used -= 1;
        self.used -= len;
        if empty {
            if !was_full && !leaving {
                self.unlink(at);
            }
            let page = &mut self.pages[at];
            self.held -= page.slots.len();
            page.slots = Box::default();
            page.leaving = false;
            page.next = self.spare;
            self.spare = number(at);
            if self.used == 0 {
                *self = Slab::default();
            }
        } else if was_full && !leaving {
            self.link(at);
        }
    }

    /// The routes of two slices, of pages for other lengths each.
    fn both(&mut self, a: &Slice, b: &Slice) -> (&mut [M], &mut [M]) {
        let pages = self.pages.get_disjoint_mut([a.page(), b.page()]);
        let [x, y] = pages.expect("invariant: another page has the other slice");
        (
            &mut x.slots[a.start()..][..a.len()],
            &mut y.slots[b.start()..][..b.len()],
        )
    }

    /// A free slice for `len` routes, and for one more if they are an odd number, so that not
    /// every neighbor that comes has all of them go to another one.
    fn take(&mut self, len: usize) -> Slice {
        let routes = len;
        let len = len.next_multiple_of(2);
        if self.lanes.len() <= len {
            let none = Lane {
                open: NO_PAGE,
                used: 0,
            };
            self.lanes.resize(len + 1, none);
        }
        let lane = &mut self.lanes[len];
        lane.used += 1;
        self.used += len;
        let at = match lane.open {
            NO_PAGE => self.add(len),
            open => index(open),
        };
        let page = &mut self.pages[at];
        let start = page.free;
        page.free = page.slots[usize::from(start)].route().next_hole();
        page.used += 1;
        if page.free == FULL {
            self.unlink(at);
        }
        let mut s = Slice {
            at: number(at) << BITS | u32::from(start),
            size: 0,
        };
        s.set_len(routes, len);
        s
    }

    /// One more page for slices of `len`. Its index.
    fn add(&mut self, len: usize) -> usize {
        let most = (PAGE / size_of::<M>() / len).max(1);
        let n = (index(self.lanes[len].used) / MORE).clamp(1, most);
        let hole = |i: usize| {
            let next = u16::try_from(i + len).unwrap_or(FULL);
            M::hole(if i + len < n * len { next } else { FULL })
        };
        // Those of nearly the usual size have that, to the octet, so that the C library gives out
        // for one length what another has given back.
        let whole = PAGE / size_of::<M>();
        let is_nearly = (whole - whole / 32..whole).contains(&(n * len));
        let slots = if is_nearly { whole } else { n * len };
        let slots = (0..slots).map(|i| match i % len {
            0 if i < n * len => hole(i),
            _ => M::NOTHING,
        });
        let page = Page {
            slots: slots.collect(),
            len: number(len),
            used: 0,
            free: 0,
            prev: NO_PAGE,
            next: NO_PAGE,
            leaving: false,
        };
        self.held += page.slots.len();
        let at = if self.spare == NO_PAGE {
            assert!(
                self.pages.len() < 1 << (u32::BITS - BITS),
                "invariant: 32 GiB of routes"
            );
            self.pages.push(page);
            self.pages.len() - 1
        } else {
            let at = index(self.spare);
            self.spare = self.pages[at].next;
            self.pages[at] = page;
            at
        };
        self.link(at);
        at
    }

    /// Put page `at` into the list of those with free slices.
    fn link(&mut self, at: usize) {
        let lane = &mut self.lanes[index(self.pages[at].len)];
        let next = std::mem::replace(&mut lane.open, number(at));
        (self.pages[at].prev, self.pages[at].next) = (NO_PAGE, next);
        if next != NO_PAGE {
            self.pages[index(next)].prev = number(at);
        }
    }

    /// Take it out of the list.
    fn unlink(&mut self, at: usize) {
        let Page {
            prev, next, len, ..
        } = self.pages[at];
        match prev {
            NO_PAGE => self.lanes[index(len)].open = next,
            prev => self.pages[index(prev)].next = next,
        }
        if next != NO_PAGE {
            self.pages[index(next)].prev = prev;
        }
    }

    /// Octets of the slices in use, and of all pages.
    ///
    /// Time: O(1).
    pub(crate) fn octets(&self) -> (usize, usize) {
        (self.used * size_of::<M>(), self.held * size_of::<M>())
    }

    /// Have what is in pages with some room go to others: [`Slab::tidy`] is to be called for
    /// every slice, and then [`Slab::end_to_tidy`].
    ///
    /// Time: O(p), p the pages, of which there is one for 8 KiB of routes.
    pub(crate) fn begin_to_tidy(&mut self) {
        for at in 0..self.pages.len() {
            let page = &self.pages[at];
            let all = page.slots.len() / index(page.len).max(1);
            if page.free != FULL
                && !page.slots.is_empty()
                && !page.leaving
                && usize::from(page.used) * 8 < all * 7
            {
                self.unlink(at);
                self.pages[at].leaving = true;
            }
        }
    }

    /// The pages that have slices yet are to keep them.
    ///
    /// Time: O(p), p the pages.
    pub(crate) fn end_to_tidy(&mut self) {
        for at in 0..self.pages.len() {
            if std::mem::take(&mut self.pages[at].leaving) && !self.pages[at].slots.is_empty() {
                self.link(at);
            }
        }
    }

    /// Have `s` in another page if its own is to go.
    ///
    /// Time: O(k), k its routes.
    pub(crate) fn tidy(&mut self, s: &mut Slice) {
        if self.pages[s.page()].leaving {
            let to = self.take(s.len());
            let (old, new) = self.both(s, &to);
            old.swap_with_slice(new);
            self.free(std::mem::replace(s, to));
        }
    }

    /// How many slices are in use, by how much room they have.
    ///
    /// Time: O(l), l the most routes a destination has.
    #[cfg(any(test, debug_assertions))]
    pub(crate) fn lives(&self) -> impl Iterator<Item = (usize, usize)> {
        (self.lanes.iter().enumerate())
            .map(|(len, l)| (len, index(l.used)))
            .filter(|(_, n)| *n > 0)
    }
}
