//! Labels that a prefix brings with it: its index in a block of ours, the same on every router
//! where the blocks are.
//!
//! Implements: RFC 8669 §4.1 (the label derived from the Label-Index TLV of the best route, and
//! which are "conflicting"). Only for routes that came with a label (RFC 8277): §3.1 has the
//! index ignored on others.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::RangeInclusive;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::Label;

use crate::attrs::Forward;
use crate::nexthop::Hop;
use crate::store::Route;
use crate::{Batches, Exported, Exporting, Output, Rib, Sessions, Sink};

/// Which prefix has which index.
#[derive(Debug, Default)]
pub(crate) struct Sids {
    /// The Segment Routing Global Block (RFC 8402 §2), if there is one.
    block: Option<RangeInclusive<u32>>,
    index: HashMap<Prefix, u32>,
    /// More than one: "all of the different prefixes MUST have their BGP Prefix-SID attribute
    /// considered to be "conflicting"" (§4.1).
    holders: HashMap<u32, Vec<Prefix>>,
    /// The label of each prefix whose label the input being handled may have changed, before it.
    before: HashMap<Prefix, Option<Label>>,
    /// Those with an index whose route it changed.
    moved: BTreeSet<Prefix>,
    /// Those that have another label though nothing changed about their route.
    others: BTreeSet<Prefix>,
    /// Where the FIB was told that each label leads.
    told: HashMap<Label, Hop>,
}

/// The index that `route` brings, one that came with a label or one of our own.
///
/// Time: O(a), a the attributes that nothing else reads.
fn index_of(route: &Route) -> Option<u32> {
    let attrs = &route.attrs;
    if attrs.nlri_rest().is_empty() && attrs.marks().forward == Forward::NextHop {
        return None;
    }
    let of = attrs
        .unknown()
        .iter()
        .find(|u| u.code == tunnel::PREFIX_SID)?;
    tunnel::label_index(&of.value)
}

impl Sids {
    /// Take the labels of `block` for prefixes with an index.
    ///
    /// Time: O(1).
    pub(crate) fn set_block(&mut self, block: &RangeInclusive<Label>) {
        self.block = Some(block.start().to_u32()..=block.end().to_u32());
    }

    /// The label that the index of `prefix` stands for; `None` without one, or if it is
    /// "conflicting" (§4.1), too large for the block or that of another prefix too.
    ///
    /// Time: O(1).
    pub(crate) fn label(&self, prefix: Prefix, past: bool) -> Option<Label> {
        if past && let Some(before) = self.before.get(&prefix) {
            return *before;
        }
        let index = self.index.get(&prefix)?;
        let block = self.block.as_ref()?;
        let label = block.start().checked_add(*index)?;
        let alone = self.holders.get(index).is_some_and(|all| all.len() == 1);
        Label::new(label).filter(|_| alone && block.contains(&label))
    }

    /// `route` is the best to `prefix` from now on.
    ///
    /// Time: O(1), and O(n) for n prefixes that have the same index, which is an error.
    pub(crate) fn chosen(&mut self, prefix: Prefix, route: Option<&Route>) {
        if self.block.is_none() {
            return;
        }
        let new = route.and_then(index_of);
        let old = self.index.get(&prefix).copied();
        if old.or(new).is_some() {
            self.moved.insert(prefix);
        }
        if old == new {
            return;
        }
        let same = |i: Option<u32>| i.and_then(|i| self.holders.get(&i)).into_iter().flatten();
        let concerned: Vec<Prefix> = same(old).chain(same(new)).copied().collect();
        for p in concerned.iter().chain([&prefix]) {
            let label = self.label(*p, false);
            self.before.entry(*p).or_insert(label);
        }
        if let Some(i) = old
            && let Some(all) = self.holders.get_mut(&i)
        {
            all.retain(|p| *p != prefix);
            if all.is_empty() {
                self.holders.remove(&i);
            }
        }
        match new {
            Some(i) => {
                self.holders.entry(i).or_default().push(prefix);
                self.index.insert(prefix, i);
            }
            None => {
                self.index.remove(&prefix);
            }
        }
        self.others
            .extend(concerned.iter().filter(|p| **p != prefix));
    }

    /// Whether the input being handled changed anything here.
    fn is_settled(&self) -> bool {
        self.moved.is_empty() && self.others.is_empty() && self.before.is_empty()
    }
}

impl Rib {
    /// Give a prefix whose routes with labels have an index the label of `block` that it stands
    /// for ([`Rib::set_labels`]). Before any neighbor comes.
    ///
    /// Time: O(1).
    pub fn set_label_block(&mut self, block: &RangeInclusive<Label>) {
        self.s.sids.set_block(block);
    }

    /// The end of an input: the neighbors are told of the labels that changed with the index of
    /// another prefix, and the FIB where each leads. "Implementations SHOULD ensure all impacted
    /// prefixes revert to using the label indices corresponding to these newly "acceptable" BGP
    /// Prefix-SID attributes" (§4.1).
    ///
    /// Time: O(1) where nothing changed, and O(p) for p neighbors for each prefix concerned.
    pub(crate) fn follow_sids(&mut self, out: &mut impl Sink) {
        if self.s.sids.is_settled() {
            return;
        }
        let family = |p: Prefix| match p {
            Prefix::V6 { .. } => AddressFamily::IPV6_UNICAST,
            _ => AddressFamily::IPV4_UNICAST,
        };
        let sids = &mut self.s.sids;
        let others = std::mem::take(&mut sids.others);
        let moved: Vec<Prefix> = std::mem::take(&mut sids.moved)
            .union(&others)
            .copied()
            .collect();
        // The labels that led somewhere lead nowhere, but for those that a prefix has now.
        let mut leads: BTreeMap<Label, Option<Hop>> =
            (sids.before.values().filter_map(|l| Some(((*l)?, None)))).collect();
        for prefix in moved {
            let dest = self.tables.get(family(prefix)).and_then(|t| t.get(prefix));
            let best = dest.and_then(|d| self.s.best(d));
            let through = best.filter(|r| r.attrs.marks().forward == Forward::NextHop);
            if let Some(label) = self.s.sids.label(prefix, false) {
                let hop = through.and_then(|r| self.s.nexthops.hop(r.next_hop()));
                leads.insert(label, hop);
            }
        }
        for (label, hop) in leads {
            let told = &mut self.s.sids.told;
            let had = match hop {
                Some(hop) => told.insert(label, hop),
                None => told.remove(&label),
            };
            if had != hop {
                out.put(Output::Label { label, hop });
            }
        }
        let mut batches = Batches::default();
        for prefix in others {
            if self.s.deferred(family(prefix)) {
                continue;
            }
            let dest = self.tables.get(family(prefix)).and_then(|t| t.get(prefix));
            let best = dest.and_then(|d| self.s.best(d));
            self.s
                .relabeled(family(prefix), prefix, best.as_ref(), &mut batches);
        }
        self.s.emit(&mut batches, out);
        self.s.sids.before.clear();
    }
}

impl Sessions {
    /// Tell the neighbors that have the routes of `family` with labels that `best` to `prefix` has
    /// another one.
    ///
    /// Time: O(p), p the neighbors.
    fn relabeled(
        &mut self,
        family: AddressFamily,
        prefix: Prefix,
        best: Option<&Route>,
        batches: &mut Batches,
    ) {
        for id in self.up_ids() {
            if !self.peer(id).info.options.edge.labels(family) {
                continue;
            }
            let past = Exporting {
                past: true,
                ..self.exporting()
            };
            let before = self.exported(past, family, prefix, best, id);
            let after = self.exported(self.exporting(), family, prefix, best, id);
            // It may have been told of a label in between: whatever it has, this is news.
            let had = before
                .as_ref()
                .or(after.as_ref())
                .map(Exported::without_label);
            let batch = batches.get(id, family);
            self.offer(id, (family, prefix), (had, after), None, batch);
        }
    }
}
