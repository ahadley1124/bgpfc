//! What the RIB thread has for the FIB thread, in order, and what waits for room there.
//!
//! The kernel takes routes more slowly than the RIB chooses them: a neighbor with a full
//! table that goes away gives it work for seconds. The other neighbors are told all the
//! same: a change that finds the FIB thread's queue full waits here, and the RIB goes on.
//! What waits is bounded by the table (AGENTS.md §3, "Backpressure"): once it has grown to
//! twice what it was, the changes of one destination become one, from what the FIB had
//! before the first of them to what the last one says.
//!
//! A kernel that is slow has a whole table wait here, so it lies in small pieces that go
//! one by one as it takes them, and nothing is copied for it to grow ([`List`]).

use std::cell::RefCell;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::Ipv4Addr;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::{Duration, Instant};

use bgpfc_rib::{FibChange, Hops};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::messages::FibMsg;
use crate::rib::FIB_BATCH;

/// How long the RIB thread waits at the most, with nothing else to do, before it looks
/// for room again. The FIB thread's queue has work for much longer.
const LOOK: Duration = Duration::from_millis(2);

/// Changes that wait before those of one destination are made one.
const MERGE_AT: usize = 1 << 16;

/// The FIB thread is gone.
#[derive(Debug)]
pub(crate) struct Gone;

/// The RIB thread's end of the FIB thread's queue.
pub(crate) struct FibQueue {
    tx: SyncSender<FibMsg>,
    waiting: RefCell<Waiting>,
}

/// What found no room, in order.
#[derive(Default)]
struct Waiting {
    /// The first, as it is handed on.
    ready: Option<FibMsg>,
    parts: VecDeque<Part>,
    known: Known,
}

/// The hops of the changes, each once.
#[derive(Default)]
struct Known {
    hops: Vec<Hops>,
    numbers: HashMap<Hops, u32>,
}

enum Part {
    Changes(Changes),
    Other(FibMsg),
}

/// Changes one after the other with nothing between.
struct Changes {
    list: List,
    /// How many there may be before they are merged.
    merge_at: usize,
    /// Whether the input of the last has more to come.
    more: bool,
}

/// A [`FibChange`], its hops by number: 0 for none.
#[derive(Clone, Copy)]
struct Short {
    family: AddressFamily,
    prefix: Prefix,
    next_hop: u32,
    previous: u32,
}

const _: () = assert!(size_of::<Short>() <= 32);

/// The same for IPv4 unicast, of which most tables have the most.
#[derive(Clone, Copy)]
struct ShortV4 {
    addr: Ipv4Addr,
    len: u8,
    next_hop: u32,
    previous: u32,
}

const _: () = assert!(size_of::<ShortV4>() == 16);

/// Changes in a chunk at the most: few enough that one half empty is nothing.
const CHUNK: usize = 256;

/// Changes in the order they came, however many at a time, in chunks: each but the last has no
/// more room than it needs, and is freed once its changes are taken.
#[derive(Default)]
struct List {
    chunks: VecDeque<Chunk>,
    /// How many of the first chunk were taken.
    gone: usize,
    len: usize,
}

/// Each but the last of a list has half of [`CHUNK`] or more.
enum Chunk {
    V4(Vec<ShortV4>),
    Any(Vec<Short>),
}

/// Where the change of each destination is in a [`List`], which has the destinations: an open
/// hash table of 5 to 11 octets for each change, where a `HashMap` would take more than the
/// list.
struct Places {
    /// A place, or [`FREE`]. A power of two of them, a quarter free at the least.
    slots: Vec<u32>,
    hasher: RandomState,
}

const FREE: u32 = u32::MAX;

impl Known {
    fn number(&mut self, hops: Option<Hops>) -> u32 {
        let Some(hops) = hops else {
            return 0;
        };
        match self.numbers.entry(hops) {
            Entry::Occupied(e) => *e.get(),
            Entry::Vacant(e) => {
                self.hops.push(e.key().clone());
                // invariant: at most two for each change there is memory for.
                *e.insert(u32::try_from(self.hops.len()).unwrap())
            }
        }
    }

    fn hops(&self, number: u32) -> Option<Hops> {
        // invariant: 32 bits fit.
        let at = usize::try_from(number).unwrap().checked_sub(1)?;
        self.hops.get(at).cloned()
    }
}

impl Waiting {
    /// Time: O(1) for each change, over all of them.
    fn add(&mut self, changes: Vec<FibChange>, more: bool) {
        if !matches!(self.parts.back(), Some(Part::Changes(_))) {
            self.parts.push_back(Part::Changes(Changes {
                list: List::default(),
                merge_at: MERGE_AT,
                more,
            }));
        }
        let Some(Part::Changes(last)) = self.parts.back_mut() else {
            // invariant: just put there.
            unreachable!()
        };
        for c in changes {
            last.list.push(Short {
                family: c.family,
                prefix: c.prefix,
                next_hop: self.known.number(c.next_hop),
                previous: self.known.number(c.previous),
            });
        }
        last.more = more;
        if last.list.len >= last.merge_at {
            last.merge();
        }
    }

    /// The next message.
    fn take(&mut self) -> Option<FibMsg> {
        if let Some(msg) = self.ready.take() {
            return Some(msg);
        }
        let mut first = match self.parts.pop_front()? {
            Part::Other(msg) => return Some(msg),
            Part::Changes(first) => first,
        };
        let long = |s: Short| FibChange {
            family: s.family,
            prefix: s.prefix,
            next_hop: self.known.hops(s.next_hop),
            previous: self.known.hops(s.previous),
        };
        let mut changes = Vec::with_capacity(first.list.len.min(FIB_BATCH));
        changes.extend(first.list.drain().take(FIB_BATCH).map(long));
        let left = first.list.len > 0;
        let more = left || first.more;
        if left {
            self.parts.push_front(Part::Changes(first));
        }
        Some(FibMsg::Changes { changes, more })
    }

    fn is_empty(&self) -> bool {
        self.ready.is_none() && self.parts.is_empty()
    }
}

impl Changes {
    /// Make those of each destination one, in the place of the first.
    ///
    /// Time: O(n), n the changes there are, which are twice as many as after the merge
    /// before.
    fn merge(&mut self) {
        let mut places = Places::new(self.list.len);
        let mut merged = List::default();
        // What was looked at is freed on the way.
        for c in self.list.drain() {
            match places.find(&merged, &c) {
                Ok(place) => merged.set_next_hop(place, c.next_hop),
                Err(slot) => places.slots[slot] = merged.push(c),
            }
        }
        self.merge_at = (2 * merged.len).max(MERGE_AT);
        self.list = merged;
    }
}

impl List {
    /// Add `c` as the last one. Its place, which stays as long as none is taken.
    ///
    /// Time: O(1), over all of them.
    fn push(&mut self, c: Short) -> u32 {
        self.len += 1;
        if !self.chunks.back_mut().is_some_and(|last| last.push(c)) {
            if let Some(full) = self.chunks.back_mut() {
                full.fit();
            }
            self.chunks.push_back(Chunk::of(c));
        }
        let last = self.chunks.len() - 1;
        // invariant: half a chunk of changes or more for each before the last, and there is
        // no memory for so many.
        u32::try_from(last * CHUNK + self.chunks[last].len() - 1).unwrap()
    }

    /// Take them, the first ones first; those not asked for stay.
    fn drain(&mut self) -> impl Iterator<Item = Short> {
        std::iter::from_fn(|| {
            let first = self.chunks.front()?;
            let c = first.get(self.gone);
            self.gone += 1;
            self.len -= 1;
            if self.gone == first.len() {
                self.chunks.pop_front();
                self.gone = 0;
            }
            Some(c)
        })
    }

    /// The one at a place that [`List::push`] gave.
    fn get(&self, place: u32) -> Short {
        let (chunk, at) = split(place);
        self.chunks[chunk].get(at)
    }

    fn set_next_hop(&mut self, place: u32, next_hop: u32) {
        let (chunk, at) = split(place);
        match &mut self.chunks[chunk] {
            Chunk::V4(list) => list[at].next_hop = next_hop,
            Chunk::Any(list) => list[at].next_hop = next_hop,
        }
    }
}

/// The chunk of a place, and where in it.
fn split(place: u32) -> (usize, usize) {
    // invariant: 32 bits fit.
    let place = usize::try_from(place).unwrap();
    (place / CHUNK, place % CHUNK)
}

impl Chunk {
    fn of(c: Short) -> Chunk {
        ShortV4::of(&c).map_or_else(|| Chunk::Any(vec![c]), |c| Chunk::V4(vec![c]))
    }

    /// Add `c`, if there is room for it.
    fn push(&mut self, c: Short) -> bool {
        if self.len() == CHUNK {
            return false;
        }
        match (&mut *self, ShortV4::of(&c)) {
            (Chunk::V4(list), Some(c)) => list.push(c),
            (Chunk::Any(list), _) => list.push(c),
            // A chunk that ends early has at least as many as it may lack.
            (Chunk::V4(list), None) if list.len() >= CHUNK / 2 => return false,
            (Chunk::V4(list), None) => {
                let all = list.iter().map(ShortV4::short).chain([c]);
                *self = Chunk::Any(all.collect());
            }
        }
        true
    }

    /// Give back the room that is not used.
    fn fit(&mut self) {
        match self {
            Chunk::V4(list) => list.shrink_to_fit(),
            Chunk::Any(list) => list.shrink_to_fit(),
        }
    }

    fn get(&self, at: usize) -> Short {
        match self {
            Chunk::V4(list) => list[at].short(),
            Chunk::Any(list) => list[at],
        }
    }

    fn len(&self) -> usize {
        match self {
            Chunk::V4(list) => list.len(),
            Chunk::Any(list) => list.len(),
        }
    }
}

impl ShortV4 {
    fn of(c: &Short) -> Option<ShortV4> {
        match c.prefix {
            Prefix::V4 { addr, len } if c.family == AddressFamily::IPV4_UNICAST => Some(ShortV4 {
                addr,
                len,
                next_hop: c.next_hop,
                previous: c.previous,
            }),
            _ => None,
        }
    }

    fn short(&self) -> Short {
        Short {
            family: AddressFamily::IPV4_UNICAST,
            prefix: Prefix::V4 {
                addr: self.addr,
                len: self.len,
            },
            next_hop: self.next_hop,
            previous: self.previous,
        }
    }
}

impl Places {
    /// For `n` destinations at the most.
    fn new(n: usize) -> Places {
        Places {
            slots: vec![FREE; (n + n / 3 + 1).next_power_of_two()],
            hasher: RandomState::new(),
        }
    }

    /// The place in `list` of the change of `c`'s destination, or the slot for it.
    ///
    /// Time: O(1).
    fn find(&self, list: &List, c: &Short) -> Result<u32, usize> {
        let mask = self.slots.len() - 1;
        let hash = self.hasher.hash_one((c.family, c.prefix));
        // invariant: no more than the mask, which is a usize.
        let mut slot = usize::try_from(hash & mask as u64).unwrap();
        loop {
            let place = self.slots[slot];
            if place == FREE {
                return Err(slot);
            }
            let there = list.get(place);
            if (there.family, there.prefix) == (c.family, c.prefix) {
                return Ok(place);
            }
            // invariant: some slot is free.
            slot = (slot + 1) & mask;
        }
    }
}

impl FibQueue {
    pub(crate) fn new(tx: SyncSender<FibMsg>) -> FibQueue {
        FibQueue {
            tx,
            waiting: RefCell::default(),
        }
    }

    /// Loc-RIB changes, `more` if their input has more to come. Never waits.
    ///
    /// Time: O(1) for each.
    pub(crate) fn changes(&self, changes: Vec<FibChange>, more: bool) -> Result<(), Gone> {
        self.go_on()?;
        if self.is_empty() {
            return match self.tx.try_send(FibMsg::Changes { changes, more }) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(FibMsg::Changes { changes, more })) => {
                    self.waiting.borrow_mut().add(changes, more);
                    Ok(())
                }
                Err(_) => Err(Gone),
            };
        }
        self.waiting.borrow_mut().add(changes, more);
        Ok(())
    }

    /// A message of another kind, after all before. Never waits, so it is for small ones.
    pub(crate) fn post(&self, msg: FibMsg) -> Result<(), Gone> {
        self.waiting.borrow_mut().parts.push_back(Part::Other(msg));
        self.go_on()
    }

    /// The same for one as large as a part of a table: waits for room.
    pub(crate) fn send(&self, msg: FibMsg) -> Result<(), Gone> {
        while let Some(before) = self.take() {
            self.tx.send(before).map_err(|_| Gone)?;
        }
        self.tx.send(msg).map_err(|_| Gone)
    }

    /// Hand on what there is room for.
    pub(crate) fn go_on(&self) -> Result<(), Gone> {
        while let Some(msg) = self.take() {
            match self.tx.try_send(msg) {
                Ok(()) => {}
                Err(TrySendError::Full(msg)) => {
                    self.waiting.borrow_mut().ready = Some(msg);
                    break;
                }
                Err(TrySendError::Disconnected(_)) => {
                    *self.waiting.borrow_mut() = Waiting::default();
                    return Err(Gone);
                }
            }
        }
        Ok(())
    }

    /// The same between two inputs of the RIB.
    pub(crate) fn look(&self) {
        if self.go_on().is_err() {
            bgpfc_log::error!("fib thread gone");
        }
    }

    /// When to look for room again, if something waits.
    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Instant> {
        (!self.is_empty()).then(|| now + LOOK)
    }

    fn is_empty(&self) -> bool {
        self.waiting.borrow().is_empty()
    }

    fn take(&self) -> Option<FibMsg> {
        let mut waiting = self.waiting.borrow_mut();
        let msg = waiting.take();
        if msg.is_none() && !waiting.known.hops.is_empty() {
            // Nothing waits any more, and nothing keeps its room.
            *waiting = Waiting::default();
        }
        msg
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::mpsc::{Receiver, sync_channel};

    use bgpfc_rib::nexthop::Hop;
    use bgpfc_wire::encap::Encap;
    use proptest::prelude::*;

    use super::*;

    const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

    fn hops(n: u8) -> Option<Hops> {
        let hop = Hop {
            gateway: IpAddr::from([192, 0, 2, n]),
            oif: None,
            onlink: false,
            encap: Encap::None,
            source: None,
            metric: None,
        };
        (n > 0).then(|| hop.into())
    }

    fn prefix(n: u32) -> Prefix {
        let [_, a, b, c] = n.to_be_bytes();
        Prefix::new(IpAddr::from([10 + a, b, c, 0]), 24).unwrap()
    }

    /// Follows the changes as the FIB does.
    #[derive(Default)]
    struct Model {
        table: BTreeMap<Prefix, Option<Hops>>,
        open: bool,
        others: usize,
    }

    impl Model {
        fn take(&mut self, msg: FibMsg) {
            match msg {
                FibMsg::Changes { changes, more } => {
                    for c in changes {
                        let had = self.table.insert(c.prefix, c.next_hop);
                        assert_eq!(had.flatten(), c.previous, "{}", c.prefix);
                    }
                    self.open = more;
                }
                _ => self.others += 1,
            }
        }

        fn drain(&mut self, rx: &Receiver<FibMsg>, n: usize) {
            rx.try_iter().take(n).for_each(|m| self.take(m));
        }
    }

    proptest! {
        /// However much room there is when: the FIB ends with what the RIB said last, is
        /// told of each change what it was told before, and has every message.
        #[test]
        fn nothing_is_lost_and_everything_in_order(
            steps in prop::collection::vec(
                (prop::collection::vec((0u32..40, 0u8..4), 0..60), any::<bool>(), 0usize..6, 0u8..8),
                1..40,
            ),
        ) {
            let (tx, rx) = sync_channel(2);
            let queue = FibQueue::new(tx);
            let mut said = BTreeMap::new();
            let (mut model, mut others, mut last) = (Model::default(), 0, false);
            for (changes, more, room, other) in steps {
                let changes: Vec<FibChange> = (changes.into_iter())
                    .map(|(p, h)| FibChange {
                        family: V4,
                        prefix: prefix(p),
                        next_hop: hops(h),
                        previous: said.insert(prefix(p), hops(h)).flatten(),
                    })
                    .collect();
                queue.changes(changes, more).unwrap();
                last = more;
                if other == 0 {
                    queue.post(FibMsg::Verify).unwrap();
                    others += 1;
                }
                if other == 1 {
                    for part in &mut queue.waiting.borrow_mut().parts {
                        if let Part::Changes(c) = part {
                            c.merge();
                        }
                    }
                }
                model.drain(&rx, room);
            }
            while !queue.is_empty() {
                model.drain(&rx, 1);
                queue.go_on().unwrap();
            }
            model.drain(&rx, usize::MAX);
            prop_assert_eq!(&model.table, &said);
            prop_assert_eq!(model.others, others);
            prop_assert_eq!(model.open, last);
            prop_assert!(queue.waiting.borrow().known.hops.is_empty());
        }
    }

    /// The changes and other messages of [`Waiting`] as plain lists.
    enum Plain {
        Changes(Vec<FibChange>, bool),
        Other,
    }

    impl Plain {
        fn merge(list: &mut Vec<FibChange>) {
            let mut merged: Vec<FibChange> = Vec::new();
            for c in list.drain(..) {
                let same = |m: &&mut FibChange| (m.family, m.prefix) == (c.family, c.prefix);
                match merged.iter_mut().find(same) {
                    Some(m) => m.next_hop = c.next_hop,
                    None => merged.push(c),
                }
            }
            *list = merged;
        }
    }

    /// Destination `n` of the kind `kind`; two kinds differ in the family alone.
    fn change(kind: u8, n: u32, next_hop: u8, previous: u8) -> FibChange {
        let six = Prefix::new(format!("2001:db8:{n:x}::").parse().unwrap(), 48);
        let (family, prefix) = match kind {
            0 => (AddressFamily::IPV6_UNICAST, six.unwrap()),
            1 => (AddressFamily::LABELS, prefix(n)),
            _ => (V4, prefix(n)),
        };
        FibChange {
            family,
            prefix,
            next_hop: hops(next_hop),
            previous: hops(previous),
        }
    }

    /// Octets of the room that the chunks of what waits have.
    fn room(waiting: &Waiting) -> usize {
        let of = |c: &Chunk| match c {
            Chunk::V4(list) => list.capacity() * size_of::<ShortV4>(),
            Chunk::Any(list) => list.capacity() * size_of::<Short>(),
        };
        let lists = waiting.parts.iter().filter_map(|p| match p {
            Part::Changes(c) => Some(&c.list),
            Part::Other(_) => None,
        });
        lists.flat_map(|l| &l.chunks).map(of).sum()
    }

    /// Changes, `n` in each batch, from every so many kinds.
    fn batches() -> impl Strategy<Value = Vec<FibChange>> {
        let few = (0u8..12, 0u32..60, 0u8..4, 0u8..4);
        let v4 = (Just(2u8), 0u32..600, 0u8..4, 0u8..4);
        prop_oneof![
            prop::collection::vec(few.clone(), 0..4),
            prop::collection::vec(few, 0..300),
            prop::collection::vec(v4, 0..700),
        ]
        .prop_map(|all| {
            all.into_iter()
                .map(|(k, n, h, p)| change(k, n, h, p))
                .collect()
        })
    }

    proptest! {
        /// Whatever comes in batches of any size, and is merged when: the messages are, one
        /// by one, those that plain lists would give.
        #[test]
        fn messages_are_those_of_plain_lists(
            steps in prop::collection::vec((batches(), any::<bool>(), 0usize..5, 0u8..10), 1..20),
        ) {
            let mut waiting = Waiting::default();
            let mut plain: VecDeque<Plain> = VecDeque::new();
            let end = [(Vec::new(), false, usize::MAX, 2)];
            for (changes, more, takes, other) in steps.into_iter().chain(end) {
                waiting.add(changes.clone(), more);
                match plain.back_mut() {
                    Some(Plain::Changes(list, m)) => {
                        list.extend(changes);
                        *m = more;
                    }
                    _ => plain.push_back(Plain::Changes(changes, more)),
                }
                if other == 0 {
                    waiting.parts.push_back(Part::Other(FibMsg::Verify));
                    plain.push_back(Plain::Other);
                }
                if other == 1 {
                    for part in &mut waiting.parts {
                        if let Part::Changes(c) = part {
                            c.merge();
                        }
                    }
                    for part in &mut plain {
                        if let Plain::Changes(list, _) = part {
                            Plain::merge(list);
                        }
                    }
                }
                for _ in 0..takes {
                    let got = waiting.take();
                    match plain.front_mut() {
                        None => {
                            prop_assert!(got.is_none() && waiting.is_empty());
                            break;
                        }
                        Some(Plain::Other) => {
                            prop_assert!(matches!(got, Some(FibMsg::Verify)));
                            plain.pop_front();
                        }
                        Some(Plain::Changes(list, m)) => {
                            let want: Vec<_> = list.drain(..list.len().min(FIB_BATCH)).collect();
                            let want_more = !list.is_empty() || *m;
                            if list.is_empty() {
                                plain.pop_front();
                            }
                            let Some(FibMsg::Changes { changes, more }) = got else {
                                return Err(TestCaseError::fail("no changes"));
                            };
                            prop_assert_eq!(changes, want);
                            prop_assert_eq!(more, want_more);
                        }
                    }
                }
                let waits: usize = (waiting.parts.iter())
                    .map(|p| match p {
                        Part::Changes(c) => c.list.len,
                        Part::Other(_) => 0,
                    })
                    .sum();
                // The first chunk of a part may be taken in part, the last may have room.
                let ends = 3 * CHUNK * size_of::<Short>() * waiting.parts.len();
                prop_assert!(room(&waiting) <= waits * size_of::<Short>() + ends);
            }
        }
    }

    /// Changes that come one at a time take no more room than those that come together, and
    /// what was taken takes none.
    #[test]
    fn small_batches_lie_together() {
        let n = 10_000u32;
        let octets = 10_000 * size_of::<ShortV4>();
        let mut waiting = Waiting::default();
        for i in 0..n {
            waiting.add(vec![change(2, i, 1, 0)], false);
        }
        let most = octets + CHUNK * size_of::<ShortV4>();
        assert!(room(&waiting) <= most, "{}", room(&waiting));
        for _ in 0..20 {
            waiting.take();
        }
        assert!(room(&waiting) <= most / 2, "{}", room(&waiting));
        // One of another family now and then, which keeps chunks from the shorter form.
        let mut waiting = Waiting::default();
        for i in 0..n {
            waiting.add(vec![change(u8::from(i % 130 != 0) * 2, i, 1, 0)], false);
        }
        assert!(room(&waiting) <= 2 * most, "{}", room(&waiting));
    }

    /// A kernel that takes nothing, and routes that go on changing: the RIB does not wait,
    /// and what waits is no more than the table.
    #[test]
    fn what_waits_is_bounded_by_the_table() {
        let (tx, rx) = sync_channel(1);
        let queue = FibQueue::new(tx);
        let mut model = Model::default();
        let mut had = 0;
        for round in 0..200u32 {
            let hop = u8::try_from(round % 3).unwrap();
            for from in (0..2000).step_by(250) {
                let change = |n| FibChange {
                    family: V4,
                    prefix: prefix(n),
                    next_hop: hops(hop),
                    previous: hops(had),
                };
                let some = (from..from + 250).map(change).collect();
                queue.changes(some, false).unwrap();
            }
            had = hop;
            assert!(queue.next_deadline(Instant::now()).is_some());
            let waits: usize = (queue.waiting.borrow().parts.iter())
                .map(|p| match p {
                    Part::Changes(c) => c.list.len,
                    Part::Other(_) => 0,
                })
                .sum();
            assert!(waits < MERGE_AT + 2000, "{waits}");
        }
        // A large one goes after them.
        std::thread::scope(|s| {
            let model = &mut model;
            s.spawn(move || {
                while let Ok(msg) = rx.recv() {
                    let last = matches!(msg, FibMsg::Reconcile(..));
                    model.take(msg);
                    if last {
                        break;
                    }
                }
            });
            queue
                .send(FibMsg::Reconcile(bgpfc_rib::Shard::default(), Vec::new()))
                .unwrap();
        });
        assert!(model.table.values().all(|h| *h == hops(had)));
        assert_eq!(model.table.len(), 2000);
        assert!(queue.next_deadline(Instant::now()).is_none());
    }

    #[test]
    fn a_fib_thread_that_is_gone_is_told_of() {
        let (tx, rx) = sync_channel(1);
        let queue = FibQueue::new(tx);
        drop(rx);
        assert!(queue.changes(Vec::new(), false).is_err());
        assert!(queue.post(FibMsg::Verify).is_err());
        assert!(queue.send(FibMsg::Verify).is_err());
    }
}
