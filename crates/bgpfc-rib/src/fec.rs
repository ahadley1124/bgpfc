//! Labels of our own for the routes of the protocols that a file in BIRD's language has give
//! some, and the routes that say where packets with them go.
//!
//! Implements: RFC 3031 §3.5 and §3.15 (which packets are treated alike, and so share a label,
//! is this router's own matter), RFC 8277 §3.2.2 (a router that makes itself the next hop of a
//! labeled route gives a label of its own, for which it swaps in the one it was given).
//!
//! A route gets its label as it comes in, once import policy has had its say, and keeps it as
//! [`Extra::label`](crate::Extra::label). Which routes share one says the [`LabelPolicy`]. For
//! each label there is a route to it, one of the family
//! [`AddressFamily::LABELS`](bgpfc_wire::types::AddressFamily::LABELS), which goes where the
//! route went that the label was given for. The label is free again with the last route that
//! has it.
//!
//! In bgpfcd's own language labels are for next hops instead ([`crate::labels`]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::attribute::Origin;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::Label;

use crate::attrs::{Forward, PathAttrs};
use crate::extra::Extra;
use crate::local;
use crate::multipath::Weighted;
use crate::nexthop::Target;

/// Which routes share a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LabelPolicy {
    /// None: the route has no label.
    None = 0,
    /// Those that say the same number.
    Static = 1,
    /// Each has its own, whatever its next hop is.
    Prefix = 2,
    /// Those of one next hop, with one label from there.
    Aggregate = 3,
    /// All: what comes with it is looked up in the VRF.
    Vrf = 4,
}

impl LabelPolicy {
    /// All of them, each in the place of its number.
    pub const ALL: [LabelPolicy; 5] = [
        LabelPolicy::None,
        LabelPolicy::Static,
        LabelPolicy::Prefix,
        LabelPolicy::Aggregate,
        LabelPolicy::Vrf,
    ];
}

/// What a route says of its label, or is to have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Labeling {
    /// How it comes by one.
    pub policy: Option<LabelPolicy>,
    /// The label: with [`LabelPolicy::Static`] the one wanted, and then the one that it has.
    pub label: Option<u32>,
    /// Routes of one next hop that differ in this do not share a label
    /// ([`LabelPolicy::Aggregate`]).
    pub class: Option<u32>,
}

impl Labeling {
    /// The label, if the route has one.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn given(&self) -> Option<Label> {
        self.policy.filter(|p| *p != LabelPolicy::None)?;
        self.label.and_then(Label::new)
    }
}

/// A protocol whose routes get labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Labeler {
    /// What it is called, by which it is known when others come and go.
    pub name: String,
    /// Its number among the sources of the configuration ([`Extra::source`](crate::Extra)).
    pub source: u16,
    /// The neighbors that it is, if it is of BGP.
    pub neighbor: Option<Prefix>,
    /// The labels that it gives: the first, and the one after the last.
    pub range: (u32, u32),
    /// Those that a route may ask for.
    pub fixed: (u32, u32),
    /// The interface of its VRF.
    pub vrf: Option<String>,
    /// Whether there are to be routes to its labels.
    pub announces: bool,
}

/// What routes share a label for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    /// The destination, and the number of the route to it.
    Prefix(AddressFamily, Prefix, u32),
    /// The next hop, or the hops that the routes came with, and the class.
    Way(Target, Option<Arc<[Weighted]>>, Option<u32>),
    Vrf,
}

/// A label in use.
#[derive(Debug)]
struct Fec {
    /// Whose it is, by its place among the labelers.
    by: usize,
    /// `None` if a route asked for this very one.
    key: Option<Key>,
    /// How many next hops there are of routes with it.
    users: u32,
    way: Way,
}

/// Where packets with a label go: what the route to it has from the one it is for.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Way {
    forward: Forward,
    next_hop: NextHop,
    /// The labels for the next hop.
    rest: Box<[u8]>,
    hops: Option<Arc<[Weighted]>>,
}

impl Way {
    fn of(attrs: &PathAttrs) -> Way {
        let forward = match attrs.marks.forward {
            Forward::NextHop => Forward::Loose,
            other => other,
        };
        Way {
            forward,
            next_hop: attrs.next_hop,
            rest: attrs.nlri_rest.clone(),
            hops: attrs.extra.as_ref().and_then(|e| e.hops.clone()),
        }
    }
}

/// Which numbers are taken, a bit for each.
#[derive(Debug, Default)]
struct Numbers {
    words: Vec<u64>,
    /// For the first number of each range that was asked for one: a number that all below it
    /// in the range are taken.
    from: HashMap<u32, u32>,
}

impl Numbers {
    fn has(&self, n: u32) -> bool {
        let word = self.words.get(place(n)).copied().unwrap_or(0);
        word >> (n % 64) & 1 == 1
    }

    fn take(&mut self, n: u32) {
        if self.words.len() <= place(n) {
            self.words.resize(place(n) + 1, 0);
        }
        self.words[place(n)] |= 1 << (n % 64);
    }

    fn give_back(&mut self, n: u32) {
        if let Some(word) = self.words.get_mut(place(n)) {
            *word &= !(1 << (n % 64));
        }
        for (first, from) in &mut self.from {
            if *first <= n {
                *from = n.min(*from);
            }
        }
    }

    /// The lowest that is free of those from `first` to before `end`.
    ///
    /// Time: O(1) amortized, as the numbers below the last one found are not looked at again
    /// until one is given back.
    fn lowest(&mut self, (first, end): (u32, u32)) -> Option<u32> {
        let from = self.from.get(&first).copied().unwrap_or(first);
        let found = (from..end).find(|n| !self.has(*n));
        self.from.insert(first, found.unwrap_or(end));
        found
    }

    /// The last that is taken of those from `first` to before `end`.
    fn last(&self, (first, end): (u32, u32)) -> Option<u32> {
        (first..end).rev().find(|n| self.has(*n))
    }
}

/// The word that the bit of `n` is in.
fn place(n: u32) -> usize {
    // invariant: a label has 20 bits.
    usize::try_from(n / 64).unwrap_or(usize::MAX)
}

/// The labels that routes have.
#[derive(Debug, Default)]
pub(crate) struct Fecs {
    labelers: Vec<Labeler>,
    taken: Numbers,
    all: HashMap<u32, Fec>,
    index: HashMap<(usize, Key), u32>,
    /// Those whose routes may have to change.
    changed: Vec<u32>,
    /// Routes were left without one, as there was none, or not the one that they asked for.
    pub(crate) wanting: bool,
}

/// A route that is to have a label, by the number among the labelers of the protocol it is from,
/// its destination and the number of the route to it.
pub(crate) type Wants = (usize, (AddressFamily, Prefix, u32));

impl Fecs {
    /// Give labels to the routes of `labelers`. Those that have one keep it, until they come
    /// anew where the range is another.
    ///
    /// Time: O(n p), n the labels, p the labelers.
    pub(crate) fn set(&mut self, labelers: Vec<Labeler>) {
        let old = std::mem::replace(&mut self.labelers, labelers);
        let now = |by: usize| {
            let was = old.get(by)?;
            let at = self.labelers.iter().position(|l| l.name == was.name)?;
            Some((at, self.labelers[at].range == was.range))
        };
        for (label, fec) in &mut self.all {
            // What is there no longer has no label more to give, but takes back those it gave.
            fec.by = now(fec.by).map_or(usize::MAX, |(at, _)| at);
            self.changed.push(*label);
        }
        let index = std::mem::take(&mut self.index).into_iter();
        let kept = index.filter_map(|((by, key), label)| {
            let (at, _) = now(by).filter(|(_, same)| *same)?;
            Some(((at, key), label))
        });
        self.index = kept.collect();
    }

    /// Whether any protocol gives labels.
    ///
    /// Time: O(1).
    pub(crate) fn is_empty(&self) -> bool {
        self.labelers.is_empty()
    }

    /// The labeler of a route from `peer` or, of our own, of the protocol `source`.
    ///
    /// Time: O(p), p the protocols that give labels.
    pub(crate) fn labeler(&self, peer: IpAddr, source: Option<u16>) -> Option<usize> {
        self.labelers.iter().position(|l| match l.neighbor {
            Some(n) => n.covers(peer),
            None => source == Some(l.source),
        })
    }

    /// The interface of the VRF of the labeler `by`.
    pub(crate) fn vrf(&self, by: usize) -> Option<&str> {
        self.labelers.get(by)?.vrf.as_deref()
    }

    /// Give the route with `attrs` its label, as its policy says. `vrf` is the hop into the VRF
    /// of its protocol. Whether that went well: a route that is to have a label and gets none
    /// is not to be used.
    ///
    /// Time: O(1) amortized, and O(n) in the next hops of a route that goes several ways.
    pub(crate) fn give(
        &mut self,
        (by, to): Wants,
        vrf: Option<&Arc<[Weighted]>>,
        attrs: &mut PathAttrs,
    ) -> bool {
        let Some(says) = attrs.extra.as_ref().map(|e| e.label) else {
            return true;
        };
        let key = match says.policy.unwrap_or(LabelPolicy::None) {
            LabelPolicy::None => return true,
            LabelPolicy::Static => match says.label.filter(|l| *l >= Label::FIRST.to_u32()) {
                // Neither has one of the reserved labels one to it.
                None => return true,
                Some(label) => return self.give_this(by, label, attrs),
            },
            LabelPolicy::Prefix => Key::Prefix(to.0, to.1, to.2),
            LabelPolicy::Aggregate => {
                let hops = attrs.extra.as_ref().and_then(|e| e.hops.clone());
                let target = Target {
                    label: None,
                    ..attrs.target()
                };
                Key::Way(target, hops, says.class)
            }
            LabelPolicy::Vrf => {
                let Some(vrf) = vrf else { return true };
                attrs.marks.forward = Forward::Hops;
                attrs.nlri_rest = Box::default();
                attrs.extra.get_or_insert_default().hops = Some(Arc::clone(vrf));
                Key::Vrf
            }
        };
        let id = (by, key);
        let label = if let Some(label) = self.index.get(&id) {
            *label
        } else {
            let range = self.labelers.get(by).map_or((0, 0), |l| l.range);
            let Some(label) = self.taken.lowest(range) else {
                self.wanting = true;
                return false;
            };
            self.begin(label, by, Some(id.1.clone()), attrs);
            self.index.insert(id, label);
            label
        };
        self.leads(label, attrs);
        true
    }

    /// Give it `label`, which it asks for: one of its protocol's own, or a free one.
    fn give_this(&mut self, by: usize, label: u32, attrs: &mut PathAttrs) -> bool {
        match self.all.get(&label) {
            Some(fec) if fec.by == by && fec.key.is_none() => {}
            None if (self.labelers.get(by))
                .is_some_and(|l| (l.fixed.0..l.fixed.1).contains(&label)) =>
            {
                self.begin(label, by, None, attrs);
            }
            _ => {
                self.wanting = true;
                return false;
            }
        }
        self.leads(label, attrs);
        true
    }

    fn begin(&mut self, label: u32, by: usize, key: Option<Key>, attrs: &PathAttrs) {
        self.taken.take(label);
        let way = Way::of(attrs);
        let users = 0;
        self.all.insert(
            label,
            Fec {
                by,
                key,
                users,
                way,
            },
        );
        self.changed.push(label);
    }

    /// `label` goes where the route with `attrs` does, which has it.
    fn leads(&mut self, label: u32, attrs: &mut PathAttrs) {
        let way = Way::of(attrs);
        if let Some(fec) = self.all.get_mut(&label)
            && fec.way != way
        {
            fec.way = way;
            self.changed.push(label);
        }
        attrs.extra.get_or_insert_default().label.label = Some(label);
    }

    /// There is a next hop more, or one less, of routes with `label`: with the last one it is
    /// free.
    ///
    /// Time: O(1), and O(r) for the last, r the ranges in use.
    pub(crate) fn count(&mut self, label: Label, more: bool) {
        let label = label.to_u32();
        let Some(fec) = self.all.get_mut(&label) else {
            return;
        };
        if more {
            fec.users += 1;
            return;
        }
        fec.users = fec.users.saturating_sub(1);
        if fec.users > 0 {
            return;
        }
        if let Some(key) = fec.key.take() {
            let id = (fec.by, key);
            // One from before a change of the range has made room for another.
            if self.index.get(&id) == Some(&label) {
                self.index.remove(&id);
            }
        }
        self.all.remove(&label);
        self.taken.give_back(label);
        self.changed.push(label);
    }

    /// The labels whose routes are to be looked at again.
    pub(crate) fn take_changed(&mut self) -> Vec<u32> {
        let mut changed = std::mem::take(&mut self.changed);
        changed.sort_unstable();
        changed.dedup();
        changed
    }

    /// The attributes of the route to `label`, if there is to be one.
    ///
    /// Time: O(1).
    pub(crate) fn route(&self, label: u32) -> Option<PathAttrs> {
        let fec = self.all.get(&label)?;
        let by = self.labelers.get(fec.by).filter(|l| l.announces)?;
        let to = Prefix::Object([0; 4]);
        let mut attrs = local::attributes(to, Origin::Igp, fec.way.forward);
        attrs.next_hop = fec.way.next_hop;
        attrs.nlri_rest.clone_from(&fec.way.rest);
        attrs.extra = Some(Box::new(Extra {
            source: Some(by.source),
            hops: fec.way.hops.clone(),
            ..Extra::default()
        }));
        Some(attrs)
    }

    /// How many labels were given out of the range from the first to before the second of
    /// `range`, and the last one that is taken of those there, out of whichever range.
    ///
    /// Time: O(n), n the labels.
    pub(crate) fn taken(&self, range: (u32, u32)) -> (usize, Option<u32>) {
        let is_from_there = |fec: &&Fec| {
            let by = self.labelers.get(fec.by);
            by.is_some_and(|l| range == if fec.key.is_some() { l.range } else { l.fixed })
        };
        let count = self.all.values().filter(is_from_there).count();
        (count, self.taken.last(range))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labeler(source: u16) -> Labeler {
        Labeler {
            name: format!("p{source}"),
            source,
            neighbor: None,
            range: (1000, 1003),
            fixed: (16, 1000),
            vrf: None,
            announces: true,
        }
    }

    fn route(next_hop: [u8; 4], label: Labeling) -> PathAttrs {
        let to = "192.0.2.0/24".parse().unwrap();
        let mut attrs = local::attributes(to, Origin::Igp, Forward::NextHop);
        attrs.next_hop = NextHop::Ipv4(next_hop.into());
        attrs.extra = Some(Box::new(Extra {
            label,
            ..Extra::default()
        }));
        attrs
    }

    fn by(policy: LabelPolicy) -> Labeling {
        Labeling {
            policy: Some(policy),
            ..Labeling::default()
        }
    }

    /// The label that a route to `to` gets, and one next hop more with it.
    fn give(f: &mut Fecs, who: usize, to: &str, mut attrs: PathAttrs) -> Option<u32> {
        let to: Prefix = to.parse().unwrap();
        let wants = (who, (to.family(), to, 0));
        if !f.give(wants, None, &mut attrs) {
            return None;
        }
        let label = attrs.extra.unwrap().label.given()?;
        f.count(label, true);
        Some(label.to_u32())
    }

    #[test]
    fn each_policy_says_which_routes_share_a_label() {
        let mut f = Fecs::default();
        f.set(vec![labeler(1), labeler(2)]);
        let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
        let prefix = by(LabelPolicy::Prefix);
        assert_eq!(
            give(&mut f, 0, "192.0.2.0/24", route(a, prefix)),
            Some(1000)
        );
        // Whatever its next hop is.
        assert_eq!(
            give(&mut f, 0, "192.0.2.0/24", route(b, prefix)),
            Some(1000)
        );
        assert_eq!(f.route(1000).unwrap().next_hop, NextHop::Ipv4(b.into()));
        let all = by(LabelPolicy::Aggregate);
        assert_eq!(
            give(&mut f, 0, "198.51.100.0/24", route(a, all)),
            Some(1001)
        );
        assert_eq!(give(&mut f, 0, "203.0.113.0/24", route(a, all)), Some(1001));
        // Of another protocol, or class, another one.
        assert_eq!(give(&mut f, 1, "203.0.113.0/24", route(a, all)), Some(1002));
        let class = Labeling {
            class: Some(7),
            ..all
        };
        assert_eq!(give(&mut f, 0, "203.0.113.0/24", route(a, class)), None);
        assert!(f.wanting);
        // The lowest that is free, once the last with it has gone.
        let label = Label::new(1001).unwrap();
        f.count(label, false);
        assert_eq!(give(&mut f, 0, "203.0.113.0/24", route(a, class)), None);
        f.count(label, false);
        assert_eq!(f.route(1001), None);
        assert_eq!(
            give(&mut f, 0, "203.0.113.0/24", route(a, class)),
            Some(1001)
        );
        assert_eq!(f.taken((1000, 1003)), (3, Some(1002)));
        assert_eq!(f.take_changed(), [1000, 1001, 1002]);
        assert_eq!(
            give(&mut f, 0, "192.0.2.0/24", route(a, by(LabelPolicy::None))),
            None
        );
    }

    #[test]
    fn a_route_may_ask_for_a_label() {
        let mut f = Fecs::default();
        f.set(vec![labeler(1), labeler(2)]);
        let wants = |label| Labeling {
            label: Some(label),
            ..by(LabelPolicy::Static)
        };
        let a = [10, 0, 0, 1];
        assert_eq!(
            give(&mut f, 0, "192.0.2.0/24", route(a, wants(100))),
            Some(100)
        );
        assert_eq!(
            give(&mut f, 0, "198.51.100.0/24", route(a, wants(100))),
            Some(100)
        );
        // Another protocol's, and one that is not for that.
        assert_eq!(give(&mut f, 1, "192.0.2.0/24", route(a, wants(100))), None);
        assert_eq!(give(&mut f, 1, "192.0.2.0/24", route(a, wants(1000))), None);
        // A reserved one says nothing of its own.
        let mut reserved = route(a, wants(3));
        let to: Prefix = "192.0.2.0/24".parse().unwrap();
        assert!(f.give((0, (to.family(), to, 0)), None, &mut reserved));
        assert_eq!(f.all.len(), 1);
    }

    #[test]
    fn a_vrf_has_one_label() {
        let mut f = Fecs::default();
        f.set(vec![labeler(1)]);
        let hop = crate::nexthop::Hop::DISCARD;
        let into: Arc<[Weighted]> = [Weighted { hop, weight: 1 }].into();
        let to: Prefix = "192.0.2.0/24".parse().unwrap();
        for net in 0..2 {
            let mut attrs = route([10, 0, 0, net], by(LabelPolicy::Vrf));
            assert!(f.give((0, (to.family(), to, net.into())), Some(&into), &mut attrs));
            assert_eq!(attrs.marks.forward, Forward::Hops);
            assert_eq!(attrs.extra.unwrap().label.label, Some(1000));
        }
        assert_eq!(f.route(1000).unwrap().extra.unwrap().hops, Some(into));
        // Without a VRF, none.
        let mut attrs = route([10, 0, 0, 1], by(LabelPolicy::Vrf));
        assert!(f.give((0, (to.family(), to, 0)), None, &mut attrs));
        assert_eq!(attrs.extra.unwrap().label.label, None);
    }
}
