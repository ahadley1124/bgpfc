//! Peers that are told the same: what a change of the best route makes of them is
//! worked out and encoded once for all.
//!
//! What a peer is sent follows from the route, the session and export policy (RFC
//! 4271 §9.2). A router has many neighbors and few policies, so that for most of
//! them everything is the same but one thing: a peer is not sent its own routes.
//! Those with a session alike and a policy that does not ask who they are form a
//! group ([`Sessions::groups`]). Nothing is kept for one: a peer that is told apart
//! for a while, such as one that is still being sent its first table, is in none
//! meanwhile, and in one again afterwards.

use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::attr_set::AttrSet;
use crate::edge::Edge;
use crate::export::{self, Batch, Encoded};
use crate::pacing::Pacing;
use crate::store::{PeerId, Route};
use crate::{
    Batches, Counted, Exported, Exporting, Output, PeerInfo, Policies as _, Sessions, Sink, bgpsec,
    count,
};

/// The families of which most routes are, and whose routes need nothing of a peer
/// but what [`alike`] compares.
const FAMILIES: [AddressFamily; 2] = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];

/// Peers that are told the same of the routes of a family, two at least.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    family: AddressFamily,
    members: Vec<PeerId>,
    addrs: Arc<[IpAddr]>,
    /// Where the members are, in order.
    hops: Vec<(IpAddr, PeerId)>,
}

impl Group {
    /// Whether a route from the peer `from` with `attrs` goes through another member,
    /// which then is not told of it where the next hop stays as it is (RFC 4271 §5.1.3),
    /// so that it cannot speak for the others. Policy may have it stay. `from` is told
    /// of none of its own, whoever they go through.
    ///
    /// Time: O(log m), m the members.
    fn is_through(&self, attrs: &AttrSet, from: PeerId) -> bool {
        let next_hop = attrs.next_hop_addr().to_canonical();
        let at = self.hops.binary_search_by_key(&next_hop, |h| h.0);
        at.is_ok_and(|i| self.hops[i].1 != from)
    }
}

/// Every group, and the peers that are in none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Groups {
    groups: Vec<Group>,
    alone: [Vec<PeerId>; FAMILIES.len()],
}

impl Groups {
    /// The peers that are in no group of `family`; `None` for a family that there are
    /// no groups of.
    ///
    /// Time: O(1).
    pub(crate) fn alone(&self, family: AddressFamily) -> Option<&[PeerId]> {
        let n = FAMILIES.iter().position(|f| *f == family)?;
        Some(&self.alone[n])
    }
}

/// UPDATEs for a group, but for one of its members perhaps.
pub(crate) struct Shared {
    group: usize,
    but: Option<PeerId>,
    batch: Batch,
    /// How many routes more each of them has with it.
    more: isize,
}

/// Whether the sessions differ in nothing that export looks at.
fn alike(a: &PeerInfo, b: &PeerInfo) -> bool {
    // All by name, so that a new one cannot be forgotten here.
    let PeerInfo {
        local_addr,
        kind,
        families,
        four_octet_as,
        extended_messages,
        extended_next_hop,
        advertisement_interval,
        add_path_send,
        filters,
        role,
        reflector,
        options,
        // Who the peer is, and what is only about the routes it sends.
        addr: _,
        remote_as: _,
        router_id: _,
        receive_families: _,
        route_refresh: _,
        prefix_limits: _,
        add_path_receive: _,
        damping: _,
        restart: _,
        enhanced_refresh: _,
    } = a;
    *local_addr == b.local_addr
        && *kind == b.kind
        && *families == b.families
        && *four_octet_as == b.four_octet_as
        && *extended_messages == b.extended_messages
        && *extended_next_hop == b.extended_next_hop
        && *advertisement_interval == b.advertisement_interval
        && *add_path_send == b.add_path_send
        && *filters == b.filters
        && *role == b.role
        && *reflector == b.reflector
        && *options == b.options
}

impl Sessions {
    /// What a group is made of has changed.
    pub(crate) fn regroup(&mut self) {
        self.groups = None;
    }

    /// The groups as they are now.
    ///
    /// Time: O(1), and O(p g) the first time after a change, p the peers and g the
    /// groups.
    fn groups(&mut self) -> Arc<Groups> {
        if let Some(groups) = &self.groups {
            debug_assert_eq!(**groups, self.form_groups(), "a change was not told");
            return Arc::clone(groups);
        }
        let groups = Arc::new(self.form_groups());
        self.groups = Some(Arc::clone(&groups));
        groups
    }

    fn form_groups(&self) -> Groups {
        let mut all = Groups::default();
        // Routing over SRv6 and aggregates look at who a peer is.
        let none = self.services.is_some() || !self.summaries.is_empty();
        for (family, alone) in FAMILIES.into_iter().zip(&mut all.alone) {
            let mut found: Vec<Vec<PeerId>> = Vec::new();
            for i in 0..self.peers.len() {
                let id = PeerId::at(i);
                if self.peers[i].is_none() {
                    continue;
                }
                if none || !self.may_group(id, family) {
                    alone.push(id);
                    continue;
                }
                let info = &self.peer(id).info;
                let fits = |g: &&mut Vec<PeerId>| {
                    let first = &self.peer(g[0]).info;
                    alike(first, info) && self.cx.policies.exports_alike(first, info)
                };
                match found.iter_mut().find(fits) {
                    Some(g) => g.push(id),
                    None => found.push(vec![id]),
                }
            }
            for members in found {
                if members.len() == 1 {
                    alone.extend(members);
                    continue;
                }
                let addr = |id: &PeerId| self.peer(*id).info.addr;
                let hop = |id: &PeerId| (addr(id).to_canonical(), *id);
                let mut hops: Vec<_> = members.iter().map(hop).collect();
                hops.sort_unstable();
                all.groups.push(Group {
                    family,
                    addrs: members.iter().map(addr).collect(),
                    hops,
                    members,
                });
            }
            alone.sort_unstable();
        }
        all
    }

    /// Whether what `id` is told of `family` follows from the route alone: nothing is
    /// kept of what it has or waits for.
    fn may_group(&self, id: PeerId, family: AddressFamily) -> bool {
        let p = self.peer(id);
        let i = &p.info;
        !p.leaving
            && p.behind.is_none()
            && i.speaks(family)
            && i.advertisement_interval.is_zero()
            && p.pacing.get(family).is_none_or(Pacing::holds_none)
            && p.walks.is_empty()
            && p.wanted.is_empty()
            && i.path_limit(family).is_none()
            && i.limit(Counted::Sent, family).is_none()
            && !i.options.chooses()
            && i.options.edge == Edge::None
            && !i.options.aigp
            && !bgpsec::sends(family, i)
    }

    /// Phase 3 for the peers in groups, as [`disseminate`](Self::disseminate) has it
    /// for the others.
    ///
    /// Time: O(g), g the groups; O(p), p the peers, for those that are sent the next
    /// hops of others.
    pub(crate) fn tell_groups(
        &mut self,
        (family, prefix): (AddressFamily, Prefix),
        (old, new): (Option<&Route>, Option<&Route>),
        batches: &mut Batches,
    ) -> Arc<Groups> {
        let groups = self.groups();
        let of = |r: Option<&Route>, g: &Group| {
            (r.map(|r| r.peer)).filter(|p| g.members.binary_search(p).is_ok())
        };
        for (n, g) in groups.groups.iter().enumerate() {
            if g.family != family {
                continue;
            }
            // Those that one of the two routes is from, which they are not sent.
            let (was, is) = (of(old, g), of(new, g));
            let theirs = |id: &&PeerId| Some(**id) != was && Some(**id) != is;
            let any = g.members.iter().find(theirs).copied();
            let any = any.filter(|_| {
                ![old, new]
                    .into_iter()
                    .flatten()
                    .any(|r| g.is_through(&r.attrs, r.peer))
            });
            let told = any.map(|any| {
                if batches.made.len() <= n {
                    batches.made.resize_with(n + 1, Default::default);
                }
                let made = &mut batches.made[n];
                let (before, after) = self.exported_both(made, (family, prefix), (old, new), any);
                (any, before, after)
            });
            let told = told.filter(|(_, before, after)| {
                // Those that export left as they were have been asked about.
                let each = before.iter().zip(old).chain(after.iter().zip(new));
                let each = each.filter(|(e, r)| !std::ptr::eq(e.attrs(), Arc::as_ptr(&r.attrs)));
                !each
                    .into_iter()
                    .any(|(e, r)| g.is_through(e.attrs(), r.peer))
            });
            let Some((any, before, after)) = told else {
                for id in &g.members {
                    self.tell_one(*id, (family, prefix), (old, new), batches);
                }
                continue;
            };
            let to = &self.peer(any).info;
            let same = |b: &Exported, a: &Exported| {
                b.is(a) || export::same_rewrite(self.cx.us, family, b.attrs(), a.attrs(), to)
            };
            let had = before.is_some();
            match (&before, after) {
                (None, None) => {}
                (Some(_), None) => {
                    // The one that the route was from never had it.
                    let shared = batches.shared(&groups, n, was);
                    shared.batch.withdraw.push(prefix);
                    shared.more -= 1;
                }
                (Some(b), Some(a)) if same(b, &a) => {
                    for id in [was, is].into_iter().flatten().filter(|_| was != is) {
                        self.tell_one(id, (family, prefix), (old, new), batches);
                    }
                }
                (_, Some(a)) => {
                    let a = a.intern(&mut self.nexthops.pool);
                    let shared = batches.shared(&groups, n, is);
                    shared.batch.announce(&a, prefix);
                    shared.more += isize::from(!had);
                    if was != is {
                        if let (Some(id), true) = (was, had) {
                            // The first it hears of it.
                            count(self.peer_mut(id), family, 1);
                        }
                        if let (Some(id), true) = (is, had) {
                            batches.get(id, family).withdraw.push(prefix);
                            count(self.peer_mut(id), family, -1);
                        }
                    }
                }
            }
        }
        groups
    }

    /// Encode what there is for groups, and empty it.
    pub(crate) fn emit_shared(&mut self, batches: &mut Batches, out: &mut impl Sink) {
        let groups = std::mem::take(&mut batches.groups);
        for mut s in batches.shared.drain(..) {
            let g = &groups.groups[s.group];
            if s.more != 0 {
                for id in g.members.iter().filter(|id| Some(**id) != s.but) {
                    if let Some(p) = &mut self.peers[id.index()] {
                        count(p, g.family, s.more);
                    }
                }
            }
            let to = &self.peer(g.members[0]).info;
            match s.batch.encode(self.cx.us, g.family, to, &self.cx.names) {
                Ok(Encoded { messages, unsent }) => {
                    if !messages.is_empty() {
                        out.put(Output::SendAll {
                            peers: Arc::clone(&g.addrs),
                            but: s.but.map(|id| self.peer(id).info.addr),
                            messages,
                        });
                    }
                    if let Some(unsent) = unsent {
                        self.each(g, s.but, out, |peer| Output::NotSent {
                            peer,
                            unsent: unsent.clone(),
                        });
                    }
                }
                Err(error) => self.each(g, s.but, out, |peer| Output::EncodeFailed {
                    peer,
                    error: error.clone(),
                }),
            }
            for a in s.batch.take_sets() {
                self.nexthops.pool.release(a);
            }
        }
    }

    /// Say `what` of each of `g` but for `but`.
    fn each(
        &self,
        g: &Group,
        but: Option<PeerId>,
        out: &mut impl Sink,
        what: impl Fn(IpAddr) -> Output,
    ) {
        for id in g.members.iter().filter(|id| Some(**id) != but) {
            out.put(what(self.peer(*id).info.addr));
        }
    }

    /// What the peers have was exported by.
    pub(crate) fn exporting_before(&self) -> Exporting<'_> {
        Exporting {
            past: true,
            validation: (self.validated_by.as_deref()).unwrap_or(&*self.cx.validation),
            ..self.exporting()
        }
    }
}

impl Batches {
    /// The UPDATEs for the one at `n` of `groups`, but for `but`.
    fn shared(&mut self, groups: &Arc<Groups>, n: usize, but: Option<PeerId>) -> &mut Shared {
        if self.shared.is_empty() {
            self.groups = Arc::clone(groups);
        }
        let at = (self.shared.iter()).position(|s| s.group == n && s.but == but);
        let at = at.unwrap_or_else(|| {
            self.shared.push(Shared {
                group: n,
                but,
                batch: Batch::default(),
                more: 0,
            });
            self.shared.len() - 1
        });
        &mut self.shared[at]
    }
}
