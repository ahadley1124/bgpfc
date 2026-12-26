//! Outbound route filters: a peer says which routes it does not want, and is
//! not sent them.
//!
//! Implements: RFC 5291 §6 (what the filters do, when, and that a peer which
//! has some is sent nothing before it was heard), RFC 5292 §4 (which entry
//! decides).
//!
//! The entries come from outside, so there is a most of them: a peer that sends
//! more loses its filter, and is sent what export policy lets through, not its
//! session. A prefix is looked up by the lengths there are entries of, so that
//! the entries make no route expensive.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_wire::orf::{Change, FilterMessage, PrefixEntry, When};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::addpath::Sync;
use crate::export::Batch;
use crate::store::PeerId;
use crate::walk::Walk;
use crate::{Exporting, Rib, Sessions, Sink, members};

/// How long a peer that has filters is waited for before it is sent its routes
/// (RFC 5291 §6 names no end): one that says nothing gets them all.
const PATIENCE: Duration = Duration::from_secs(10);

/// A peer's filter for a family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Filter {
    /// By their sequence numbers.
    entries: BTreeMap<u32, PrefixEntry>,
    /// The sequence numbers of the entries for a prefix, in order.
    index: HashMap<Prefix, Vec<u32>>,
    /// The lengths of those prefixes, with how many have it, in order.
    lengths: Vec<(u8, usize)>,
}

impl Filter {
    /// Whether the peer wants `prefix`: RFC 5292 §4, the matching entry with the
    /// lowest sequence number decides; RFC 5291 §6, none does not match a filter
    /// that has entries.
    ///
    /// Time: O(l), l the prefix lengths among the entries, 33 or 129 at the
    /// most, and the entries for one prefix.
    pub(crate) fn wants(&self, prefix: Prefix) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let len = prefix.prefix_len();
        (self.lengths.iter())
            .take_while(|(l, _)| *l <= len)
            .filter_map(|(l, _)| self.index.get(&Prefix::new(prefix.addr(), *l)?))
            .filter_map(|numbers| {
                (numbers.iter())
                    .filter_map(|n| self.entries.get(n))
                    .find(|e| e.takes(len))
            })
            .min_by_key(|e| e.sequence)
            .is_some_and(|e| e.permit)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn add(&mut self, e: PrefixEntry) {
        // One with its number is replaced: the number is its place.
        if let Some(old) = self.entries.get(&e.sequence).copied() {
            self.remove(&old);
        }
        let numbers = self.index.entry(e.prefix).or_default();
        let at = numbers.partition_point(|n| *n < e.sequence);
        numbers.insert(at, e.sequence);
        if numbers.len() == 1 {
            let len = e.prefix.prefix_len();
            match self.lengths.binary_search_by_key(&len, |(l, _)| *l) {
                Ok(i) => self.lengths[i].1 += 1,
                Err(i) => self.lengths.insert(i, (len, 1)),
            }
        }
        self.entries.insert(e.sequence, e);
    }

    /// RFC 5291 §6: "ignored" where there is no such entry.
    fn remove(&mut self, e: &PrefixEntry) {
        if self.entries.get(&e.sequence) != Some(e) {
            return;
        }
        self.entries.remove(&e.sequence);
        let Some(numbers) = self.index.get_mut(&e.prefix) else {
            return;
        };
        numbers.retain(|n| *n != e.sequence);
        if numbers.is_empty() {
            self.index.remove(&e.prefix);
            let len = e.prefix.prefix_len();
            if let Ok(i) = self.lengths.binary_search_by_key(&len, |(l, _)| *l) {
                self.lengths[i].1 -= 1;
                if self.lengths[i].1 == 0 {
                    self.lengths.remove(i);
                }
            }
        }
    }

    /// Make `changes`; with more than `most` entries then, or changes that
    /// could not be read, there is no filter any more.
    fn apply(&mut self, changes: Option<&[Change]>, most: usize) -> Option<Cleared> {
        let Some(changes) = changes else {
            *self = Filter::default();
            return Some(Cleared::Unreadable);
        };
        for change in changes {
            match change {
                Change::Add(e) => self.add(*e),
                Change::Remove(e) => self.remove(e),
                Change::RemoveAll => *self = Filter::default(),
            }
            if self.len() > most {
                *self = Filter::default();
                return Some(Cleared::TooMany);
            }
        }
        None
    }
}

/// Why a peer has no filter any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleared {
    /// A change of it could not be read (RFC 5291 §6).
    Unreadable,
    /// It had more entries than the peer may have.
    TooMany,
}

/// What a message changed of a peer's filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filtered {
    /// The entries there are now.
    pub entries: usize,
    /// Why there are none, if that is not what the peer asked for.
    pub cleared: Option<Cleared>,
}

/// What a peer that may send filters for a family has sent.
#[derive(Clone, Debug, Default)]
pub(crate) struct Wanted {
    /// The filter in use.
    active: Filter,
    /// The next one: changed with DEFER, and for the peer to ask for.
    next: Option<Filter>,
    /// The most entries it may have.
    most: usize,
    /// Nothing was heard of the peer yet, so it is sent nothing.
    awaited: bool,
}

impl Wanted {
    pub(crate) fn new(most: usize) -> Wanted {
        Wanted {
            most,
            awaited: true,
            ..Wanted::default()
        }
    }

    pub(crate) fn entries(&self) -> usize {
        self.active.len()
    }
}

/// A peer that something is waited for of, until when.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Awaited {
    at: Instant,
    peer: IpAddr,
    family: AddressFamily,
}

impl Awaited {
    pub(crate) fn is(&self, peer: IpAddr, family: AddressFamily) -> bool {
        (self.peer, self.family) == (peer, family)
    }
}

impl Sessions {
    /// Whether peer `id` wants `prefix`, by its filter or by `by`'s.
    pub(crate) fn wants(
        &self,
        by: Exporting<'_>,
        id: PeerId,
        family: AddressFamily,
        prefix: Prefix,
    ) -> bool {
        let state = self.peer(id);
        // Most peers have none.
        if state.wanted.is_empty() {
            return true;
        }
        let active = || state.wanted.get(family).map(|w| &w.active);
        by.filter.or_else(active).is_none_or(|f| f.wants(prefix))
    }

    /// Whether peer `id` is still to say which routes of `family` it wants.
    pub(crate) fn awaits_filter(&self, id: PeerId, family: AddressFamily) -> bool {
        (self.peer(id).wanted.get(family)).is_some_and(|w| w.awaited)
    }
}

impl Rib {
    /// Peer `addr` came up `now`: wait for what it wants of the families it may
    /// send filters for.
    pub(crate) fn await_filters(&mut self, addr: IpAddr, now: Instant) {
        self.awaited.retain(|a| a.peer != addr);
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        if self.s.peer(id).members.is_some() {
            self.awaited.push(Awaited {
                at: now + members::PATIENCE,
                peer: addr,
                family: AddressFamily::ROUTE_TARGET,
            });
        }
        for (family, _) in self.s.peer(id).wanted.iter() {
            self.awaited.push(Awaited {
                at: now + PATIENCE,
                peer: addr,
                family,
            });
        }
    }

    /// When the next peer has been waited for long enough.
    pub(crate) fn filter_deadline(&self) -> Option<Instant> {
        self.awaited.iter().map(|a| a.at).min()
    }

    /// Send the peers that said nothing what they get without a filter.
    pub(crate) fn expire_awaited(&mut self, now: Instant, out: &mut impl Sink) {
        while let Some(i) = self.awaited.iter().position(|a| a.at <= now) {
            let a = self.awaited.swap_remove(i);
            let Some(id) = self.s.up_id(a.peer) else {
                continue;
            };
            if a.family == AddressFamily::ROUTE_TARGET {
                self.members_heard(id, now, out);
            } else {
                self.heard(id, a.family, now, out);
            }
        }
    }

    /// Peer `id` was heard about `family`: if it is the first time, it is sent
    /// its routes. Whether it was.
    pub(crate) fn heard(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        now: Instant,
        out: &mut impl Sink,
    ) -> bool {
        let state = self.s.peer_mut(id);
        let Some(w) = state.wanted.get_mut(family).filter(|w| w.awaited) else {
            return false;
        };
        w.awaited = false;
        if let Some(next) = w.next.take() {
            w.active = next;
        }
        let addr = state.info.addr;
        self.awaited
            .retain(|a| (a.peer, a.family) != (addr, family));
        if self.can_advertise(id, family) {
            self.send_table(id, Walk::first(family), now, out);
        }
        true
    }

    /// A ROUTE-REFRESH of peer `addr` with filters (RFC 5291 §6). `None` where
    /// it may send none for the family: they are ignored.
    pub fn filter(
        &mut self,
        addr: IpAddr,
        message: &FilterMessage,
        now: Instant,
        out: &mut impl Sink,
    ) -> Option<Filtered> {
        let id = self.s.up_id(addr)?;
        let family = message.family;
        let w = self.s.peer_mut(id).wanted.get_mut(family)?;
        let mut next = w.next.take().unwrap_or_else(|| w.active.clone());
        let cleared = next.apply(message.changes.as_deref(), w.most);
        let entries = next.len();
        w.next = Some(next);
        if message.when == When::Immediate && !self.heard(id, family, now, out) {
            self.refilter(id, family, now, out);
        }
        Some(Filtered { entries, cleared })
    }

    /// Put the next filter of peer `id` to use: what differs is sent or
    /// withdrawn.
    pub(crate) fn refilter(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(w) = self.s.peer_mut(id).wanted.get_mut(family) else {
            return;
        };
        let Some(next) = w.next.take() else {
            return;
        };
        let old = std::mem::replace(&mut w.active, next.clone());
        if old == next || !self.can_advertise(id, family) {
            return;
        }
        self.s.tick(now);
        let paths = self.s.peer(id).info.path_limit(family).is_some();
        let mut batch = Batch::default();
        if let Some(table) = self.tables.get(family) {
            for (prefix, dest) in table.iter() {
                if old.wants(prefix) == next.wants(prefix) {
                    continue;
                }
                if paths {
                    (self.s).sync_paths(id, family, prefix, Some(dest), Sync::Change, &mut batch);
                    continue;
                }
                let best = self.s.best(dest);
                let before = Exporting {
                    filter: Some(&old),
                    ..self.s.exporting()
                };
                let before = self.s.exported(before, family, prefix, best.as_ref(), id);
                let by = self.s.exporting();
                let after = self.s.exported(by, family, prefix, best.as_ref(), id);
                (self.s).offer(
                    id,
                    (family, prefix),
                    (before, after),
                    Some(dest),
                    &mut batch,
                );
            }
        }
        self.s.send(id, family, batch, out);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn entry() -> impl Strategy<Value = PrefixEntry> {
        // Few prefixes and lengths, so that entries overlap.
        (0..12u32, any::<bool>(), 0..4u32, 0..4u8, 0..5u8, 0..5u8).prop_map(
            |(sequence, permit, bits, len, min, max)| {
                let addr = std::net::Ipv4Addr::from(bits << 30);
                let over = |v: u8| if v == 0 { 0 } else { len + v };
                let (min, max) = (over(min), over(max));
                PrefixEntry {
                    sequence,
                    permit,
                    prefix: Prefix::new(addr.into(), len).unwrap(),
                    min,
                    max: if max == 0 { 0 } else { max.max(min) },
                }
            },
        )
    }

    fn change() -> impl Strategy<Value = Change> {
        prop_oneof![
            8 => entry().prop_map(Change::Add),
            4 => entry().prop_map(Change::Remove),
            1 => Just(Change::RemoveAll),
        ]
    }

    proptest! {
        /// Against a list looked through in order, as RFC 5292 §4 tells it.
        #[test]
        fn the_first_match_decides(changes in proptest::collection::vec(change(), 0..40)) {
            let mut filter = Filter::default();
            let mut list: Vec<PrefixEntry> = Vec::new();
            for change in &changes {
                assert_eq!(filter.apply(Some(&[*change]), 100), None);
                match change {
                    Change::Add(e) => {
                        list.retain(|o| o.sequence != e.sequence);
                        list.push(*e);
                    }
                    Change::Remove(e) => list.retain(|o| o != e),
                    Change::RemoveAll => list.clear(),
                }
                list.sort_by_key(|e| e.sequence);
                prop_assert_eq!(filter.len(), list.len());
                for bits in 0..16u32 {
                    for len in 0..=8 {
                        let addr = std::net::Ipv4Addr::from(bits << 28);
                        let p = Prefix::new(addr.into(), len).unwrap();
                        let first = list.iter().find(|e| e.matches(&p));
                        let wanted = first.map_or(list.is_empty(), |e| e.permit);
                        prop_assert_eq!(filter.wants(p), wanted, "{} by {:?}", p, list);
                    }
                }
            }
            // Nothing is left behind.
            for e in &list {
                filter.remove(e);
            }
            prop_assert_eq!(filter, Filter::default());
        }
    }

    #[test]
    fn too_many_entries_are_none() {
        let e = |sequence| {
            Change::Add(PrefixEntry {
                sequence,
                permit: true,
                prefix: "192.0.2.0/24".parse().unwrap(),
                min: 0,
                max: 0,
            })
        };
        let mut f = Filter::default();
        assert_eq!(f.apply(Some(&[e(1), e(2), e(2)]), 2), None);
        assert_eq!(f.len(), 2);
        assert_eq!(f.apply(Some(&[e(3), e(4)]), 2), Some(Cleared::TooMany));
        assert_eq!(f.apply(Some(&[e(4)]), 2), None);
        assert_eq!(f.apply(None, 2), Some(Cleared::Unreadable));
        assert_eq!(f, Filter::default());
    }
}
