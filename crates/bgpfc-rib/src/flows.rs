//! Whether a flow specification may be used: whoever asks for traffic to be
//! filtered must be the one it goes to.
//!
//! Implements: RFC 8955 §6 as RFC 9117 §4 revises it, and RFC 8956 §5. A rule is
//! checked against the best unicast routes, and again whenever those that it
//! depends on change, by what is kept for each destination prefix that some rule
//! has: who the best route to it is from, and one route to a part of it, if
//! there is one, that goes elsewhere. So a change of a unicast route costs a
//! lookup for each length of such prefixes, and looks for another such route
//! only when that one goes. While there are no rules it costs nothing.
//!
//! NOTE(interop): a rule that comes from within our AS, by its empty `AS_PATH`,
//! needs no unicast route (RFC 9117 §4.1, b.2), nor are there then any to
//! compare "with the best-match unicast route, which has been determined in
//! rule b": BIRD reads it so as well.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Instant;

use bgpfc_wire::flow;
use bgpfc_wire::nlri::Codec;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::PeerKind;

use crate::attr_set::AttrSet;
use crate::names::Names;
use crate::peer::PeerInfo;
use crate::pool::{AttrPool, Packed};
use crate::store::{FamilyMap, Table};
use crate::validation::Rejudge;
use crate::{PeerState, Rib, Sink};

/// Whether the rules of a neighbor are checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FlowValidation {
    /// They are (RFC 8955 §6: "In the absence of explicit configuration").
    #[default]
    On,
    /// They are used as they come.
    Off,
}

/// "either the address of the originator in the `ORIGINATOR_ID` Attribute or
/// the source IP address of the BGP peer, if this path attribute is not
/// present" (RFC 8955 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Originator {
    Id(RouterId),
    Peer(IpAddr),
}

/// Who a route is from: the originator, and the neighboring AS, which is the
/// leftmost of the path.
type Owner = (Originator, Option<Asn>);

fn owner(attrs: &AttrSet, from: &PeerInfo) -> Owner {
    let id = attrs.reflection().and_then(|r| r.originator);
    let originator = id.map_or(Originator::Peer(from.addr), Originator::Id);
    (originator, attrs.as_path().outside_asns().next())
}

/// What the unicast routes say of a destination prefix that rules have.
#[derive(Debug, Default)]
struct Cover {
    /// The rules, by their numbers.
    rules: BTreeSet<Prefix>,
    /// Who the best-match route is from.
    best: Option<Owner>,
    /// A more specific route from another AS than that.
    foreign: Option<Prefix>,
}

/// The rules there are.
#[derive(Debug, Default)]
pub(crate) struct Flows {
    /// Rules that nothing matches are taken all the same.
    takes_all: bool,
    /// The destination prefix of each, and whether anything matches it.
    rules: HashMap<Prefix, (Option<Prefix>, bool)>,
    covers: BTreeMap<Prefix, Cover>,
    /// How many destination prefixes there are of each length.
    lengths: BTreeMap<u8, usize>,
    /// The unicast prefixes whose best route changed since the rules were last
    /// looked at.
    moved: BTreeSet<Prefix>,
    /// Whether another rule was chosen since [`Rib::flows_changed`] was asked.
    pub(crate) chosen: bool,
}

/// The unicast routes, to look up.
#[derive(Clone, Copy)]
pub(crate) struct Unicast<'a> {
    pub(crate) tables: &'a FamilyMap<Table>,
    pub(crate) peers: &'a [Option<PeerState>],
    pub(crate) pool: &'a AttrPool,
}

impl Unicast<'_> {
    fn owner(self, r: &Packed) -> Option<Owner> {
        let peer = self.peers.get(r.peer().index())?.as_ref()?;
        Some(owner(self.pool.attrs(r), &peer.info))
    }

    fn best(self, prefix: Prefix) -> Option<Owner> {
        let table = self.tables.get(prefix.family())?;
        self.owner(table.get(prefix)?.best()?)
    }

    /// The owner of the route to the longest prefix that covers `prefix`.
    fn best_match(self, prefix: Prefix) -> Option<Owner> {
        (0..=prefix.prefix_len())
            .rev()
            .find_map(|len| self.best(Prefix::new(prefix.addr(), len)?))
    }

    /// A prefix within `prefix`, and longer, whose best route is from another
    /// AS than `asn`.
    fn foreign(self, prefix: Prefix, asn: Option<Asn>) -> Option<Prefix> {
        let table = self.tables.get(prefix.family())?;
        (table.after(Some(prefix)))
            .take_while(|(p, _)| prefix.contains(p))
            .find(|(_, d)| {
                (d.best().and_then(|r| self.owner(r))).is_some_and(|(_, other)| other != asn)
            })
            .map(|(p, _)| p)
    }

    fn cover(self, prefix: Prefix, cover: &mut Cover) {
        cover.best = self.best_match(prefix);
        cover.foreign = (cover.best).and_then(|(_, asn)| self.foreign(prefix, asn));
    }
}

impl Flows {
    /// The best route to `prefix` changed.
    ///
    /// Time: O(log n) while there are rules, n the changes not looked at.
    pub(crate) fn note(&mut self, prefix: Prefix) {
        if !self.covers.is_empty() {
            self.moved.insert(prefix);
        }
    }

    /// None yet; with `takes_all` those that no packet matches are to go on as well.
    pub(crate) fn new(takes_all: bool) -> Flows {
        Flows {
            takes_all,
            ..Flows::default()
        }
    }

    /// Whether `object` is a rule.
    pub(crate) fn knows(&self, object: Prefix) -> bool {
        self.rules.contains_key(&object)
    }

    /// Get to know the rule `object` of `family`, if it is one.
    pub(crate) fn learn(
        &mut self,
        unicast: Unicast<'_>,
        names: &Names,
        family: AddressFamily,
        object: Prefix,
    ) {
        // Asked of every route, of which most are to IP prefixes.
        if !family.is_unicast()
            && let Some(Codec::Flow { v6 }) = Codec::of(family)
        {
            self.learn_rule(unicast, names, object, v6);
        }
    }

    #[inline(never)]
    fn learn_rule(&mut self, unicast: Unicast<'_>, names: &Names, object: Prefix, v6: bool) {
        if self.rules.contains_key(&object) {
            return;
        }
        let Some((_, rule)) = names.key(object) else {
            return;
        };
        let destination = flow::destination(rule, v6);
        let matchable = (flow::components(rule, v6)).is_some_and(|all| flow::can_match(&all, v6));
        self.rules.insert(object, (destination, matchable));
        if let Some(prefix) = destination {
            let cover = self.covers.entry(prefix).or_insert_with(|| {
                *self.lengths.entry(prefix.prefix_len()).or_default() += 1;
                let mut cover = Cover::default();
                unicast.cover(prefix, &mut cover);
                cover
            });
            cover.rules.insert(object);
        }
    }

    /// Forget the rules that `known` does not know.
    pub(crate) fn sweep(&mut self, known: impl Fn(Prefix) -> bool) {
        self.rules.retain(|object, _| known(*object));
        let rules = &self.rules;
        self.covers.retain(|_, c| {
            c.rules.retain(|object| rules.contains_key(object));
            !c.rules.is_empty()
        });
        self.lengths.clear();
        for prefix in self.covers.keys() {
            *self.lengths.entry(prefix.prefix_len()).or_default() += 1;
        }
    }

    /// Whether the route to `object` that `from` sent with `attrs` is feasible;
    /// always for what is no rule.
    ///
    /// Time: O(log n), n the rules.
    pub(crate) fn admits(&self, object: Prefix, from: &PeerInfo, attrs: &AttrSet) -> bool {
        let Some((destination, matchable)) = self.rules.get(&object) else {
            return true;
        };
        // RFC 8955 §4.2: rules that "cannot match any packets ... SHOULD NOT
        // be propagated". NOTE(interop): BIRD does, and so does this with its files.
        if !matchable && !self.takes_all {
            return false;
        }
        if from.options.flow_validation == FlowValidation::Off {
            return true;
        }
        // Rule a.
        let Some(cover) = destination.and_then(|p| self.covers.get(&p)) else {
            return false;
        };
        // Rule b.2, which is for rules "originated within the local domain" (RFC 9117 §4.1). An
        // external neighbor whose own AS is not there breaks RFC 8955 §6: "the AS_PATH attribute
        // of a route received via the External Border Gateway Protocol (eBGP) contains the
        // neighboring AS in the left-most position".
        let (originator, asn) = owner(attrs, from);
        if asn.is_none() {
            return from.kind != PeerKind::External;
        }
        // Rule b.1, and RFC 9117 §4.2 for the AS: of a neighbor within our AS
        // the originator says as much.
        let same = |(by, neighbor): Owner| {
            by == originator && (from.kind != PeerKind::External || neighbor == asn)
        };
        // Rule c.
        cover.best.is_some_and(same) && cover.foreign.is_none()
    }

    /// Follow the changes of the unicast routes; the rules they may matter to,
    /// in order.
    fn settle(&mut self, unicast: Unicast<'_>) -> BTreeSet<Prefix> {
        let mut affected = BTreeSet::new();
        for changed in std::mem::take(&mut self.moved) {
            for len in self
                .lengths
                .keys()
                .take_while(|l| **l < changed.prefix_len())
            {
                let covering = Prefix::new(changed.addr(), *len);
                let Some((prefix, cover)) =
                    covering.and_then(|p| Some((p, self.covers.get_mut(&p)?)))
                else {
                    continue;
                };
                let Some((_, asn)) = cover.best else { continue };
                let was = cover.foreign;
                if was.is_none() {
                    let elsewhere = (unicast.best(changed)).is_some_and(|(_, other)| other != asn);
                    cover.foreign = elsewhere.then_some(changed);
                } else if was == Some(changed) {
                    cover.foreign = unicast.foreign(prefix, asn);
                }
                if was.is_none() != cover.foreign.is_none() {
                    affected.extend(&cover.rules);
                }
            }
            let within = crate::validation::covered(changed);
            for (prefix, cover) in self.covers.range_mut(within) {
                let was = (cover.best, cover.foreign.is_none());
                unicast.cover(*prefix, cover);
                if was != (cover.best, cover.foreign.is_none()) {
                    affected.extend(&cover.rules);
                }
            }
        }
        affected
    }
}

impl Rib {
    /// Whether the best route to some flow specification changed since the last
    /// time this was asked.
    pub fn flows_changed(&mut self) -> bool {
        std::mem::take(&mut self.s.cx.flows.chosen)
    }

    /// Judge the flow specifications again that changes of the unicast routes
    /// matter to: "a revalidation of the Flow Specification NLRI MUST be
    /// performed whenever unicast routes change" (RFC 8955 §6).
    ///
    /// Time: O(c d log n), c the changes and d the lengths of the destination
    /// prefixes that rules have.
    pub(crate) fn follow_unicast(&mut self, now: Instant, out: &mut impl Sink) {
        if self.s.cx.flows.moved.is_empty() {
            return;
        }
        let unicast = Unicast {
            tables: &self.tables,
            peers: &self.s.peers,
            pool: &self.s.nexthops.pool,
        };
        let affected: Vec<_> = (self.s.cx.flows.settle(unicast).into_iter())
            .map(|object| object..=object)
            .collect();
        if affected.is_empty() {
            return;
        }
        let mut scratch = self.scratch.take().unwrap_or_default();
        self.walk(Some(&affected), Rejudge::Flows, &mut scratch);
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }
}
