//! What the RIB thread has for the FIB thread, in order, and what waits for room there.
//!
//! The kernel takes routes more slowly than the RIB chooses them: a neighbor with a full
//! table that goes away gives it work for seconds. The other neighbors are told all the
//! same: a change that finds the FIB thread's queue full waits here, and the RIB goes on.
//! What waits is bounded by the table (AGENTS.md §3, "Backpressure"): once it has grown to
//! twice what it was, the changes of one destination become one, from what the FIB had
//! before the first of them to what the last one says.

use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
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
    /// The hops of the changes, each once.
    hops: Vec<Hops>,
    numbers: HashMap<Hops, u32>,
}

enum Part {
    Changes(Changes),
    Other(FibMsg),
}

/// Changes one after the other with nothing between.
struct Changes {
    list: VecDeque<Short>,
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

impl Waiting {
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

    /// Time: O(1) for each change, over all of them.
    fn add(&mut self, changes: Vec<FibChange>, more: bool) {
        let short = |c: FibChange| Short {
            family: c.family,
            prefix: c.prefix,
            next_hop: self.number(c.next_hop),
            previous: self.number(c.previous),
        };
        let changes: Vec<Short> = changes.into_iter().map(short).collect();
        if !matches!(self.parts.back(), Some(Part::Changes(_))) {
            self.parts.push_back(Part::Changes(Changes {
                list: VecDeque::new(),
                merge_at: MERGE_AT,
                more,
            }));
        }
        let Some(Part::Changes(last)) = self.parts.back_mut() else {
            // invariant: just put there.
            unreachable!()
        };
        last.list.extend(changes);
        last.more = more;
        if last.list.len() >= last.merge_at {
            last.merge();
        }
    }

    /// The next message.
    fn take(&mut self) -> Option<FibMsg> {
        if let Some(msg) = self.ready.take() {
            return Some(msg);
        }
        let first = match self.parts.pop_front()? {
            Part::Other(msg) => return Some(msg),
            Part::Changes(first) => first,
        };
        let Changes { mut list, more, .. } = first;
        let n = list.len().min(FIB_BATCH);
        let long = |s: Short| FibChange {
            family: s.family,
            prefix: s.prefix,
            next_hop: self.hops(s.next_hop),
            previous: self.hops(s.previous),
        };
        let changes = list.drain(..n).map(long).collect();
        let left = !list.is_empty();
        if left {
            self.parts
                .push_front(Part::Changes(Changes { list, ..first }));
        }
        let more = left || more;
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
        let mut at: HashMap<(AddressFamily, Prefix), usize> = HashMap::new();
        let mut merged: VecDeque<Short> = VecDeque::new();
        for c in self.list.drain(..) {
            match at.entry((c.family, c.prefix)) {
                Entry::Occupied(e) => merged[*e.get()].next_hop = c.next_hop,
                Entry::Vacant(e) => {
                    e.insert(merged.len());
                    merged.push_back(c);
                }
            }
        }
        self.merge_at = (2 * merged.len()).max(MERGE_AT);
        self.list = merged;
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
        if msg.is_none() && !waiting.hops.is_empty() {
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
            prop_assert!(queue.waiting.borrow().hops.is_empty());
        }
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
                    Part::Changes(c) => c.list.len(),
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
