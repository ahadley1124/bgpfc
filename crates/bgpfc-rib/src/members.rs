//! Route Target membership: a peer says which VPNs it has, and is sent the
//! routes of those alone.
//!
//! Implements: RFC 4684 §3.2 (what a peer wants is all that it said, not what
//! was chosen of it; and what a reflector tells its clients and the others),
//! §6 (which routes go, and that they wait for the peer's End-of-RIB marker, a
//! minute at the most).

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::nlri::Codec;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn;

use crate::addpath::Sync;
use crate::attr_set::AttrSet;
use crate::export::Batch;
use crate::peer::PeerInfo;
use crate::pool::Packed;
use crate::store::PeerId;
use crate::walk::Walk;
use crate::{Exporting, Rib, Sessions, Sink};

const FAMILY: AddressFamily = AddressFamily::ROUTE_TARGET;

/// How long a peer is waited for: "By default, a 60 second value should be
/// used" (RFC 4684 §6).
pub(crate) const PATIENCE: Duration = Duration::from_secs(60);

/// Whether routes of `family` are for whoever has their Route Targets.
pub(crate) const fn constrains(family: AddressFamily) -> bool {
    matches!(
        Codec::of(family),
        Some(Codec::Labeled { vpn: true, .. } | Codec::Evpn)
    )
}

/// Whether `to` is told of a membership that came from itself: RFC 4684 §3.2,
/// "the originator of an RT membership NLRI does not drop an RT membership NLRI
/// that is reflected back to it", which is how a client learns that somebody else
/// has the VPN too.
pub(crate) fn echoes(family: AddressFamily, to: &PeerInfo) -> bool {
    family == FAMILY && to.reflector.is_some_and(|r| r.client)
}

/// What a peer said.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Members {
    /// The keys of its membership routes.
    keys: BTreeSet<Box<[u8]>>,
    /// The targets among them, whole.
    targets: HashSet<ExtendedCommunity>,
    /// Those that are for several, or for all.
    wide: Vec<Box<[u8]>>,
    /// Its End-of-RIB marker has not come yet.
    awaited: bool,
}

impl Members {
    pub(crate) fn awaited() -> Members {
        Members {
            awaited: true,
            ..Members::default()
        }
    }

    fn of(keys: BTreeSet<Box<[u8]>>, awaited: bool) -> Members {
        let whole = |key: &[u8]| -> Option<ExtendedCommunity> {
            // The length, the origin AS and the target.
            let target = key.get(5..13)?.try_into().ok()?;
            (key[0] == 96).then_some(ExtendedCommunity(target))
        };
        let targets = keys.iter().filter_map(|k| whole(k)).collect();
        let wide = keys.iter().filter(|k| whole(k).is_none());
        Members {
            targets,
            wide: wide.cloned().collect(),
            keys,
            awaited,
        }
    }

    /// Whether a route with `attrs` is for the peer: one of its targets is.
    ///
    /// Time: O(c w), c the extended communities and w the memberships that are
    /// no single target.
    fn wants(&self, attrs: &AttrSet) -> bool {
        attrs.ext_communities().any(|c| {
            self.targets.contains(&c) || self.wide.iter().any(|key| vpn::is_member(key, c))
        }) || self.wide.iter().any(|key| key[0] == 0)
    }
}

impl Sessions {
    /// Whether a route of `family` with `attrs` is for peer `id`, by what it said
    /// or by `by`'s.
    pub(crate) fn has_member(
        &self,
        by: Exporting<'_>,
        id: PeerId,
        family: AddressFamily,
        attrs: &AttrSet,
    ) -> bool {
        if !constrains(family) {
            return true;
        }
        by.members
            .or(self.peer(id).members.as_deref())
            .is_none_or(|m| m.wants(attrs))
    }

    /// Whether peer `id` is still to say which VPNs it has, for `family`.
    pub(crate) fn awaits_members(&self, id: PeerId, family: AddressFamily) -> bool {
        constrains(family) && (self.peer(id).members.as_ref()).is_some_and(|m| m.awaited)
    }
}

impl Rib {
    /// The families of routes that membership decides about.
    fn constrained() -> impl Iterator<Item = AddressFamily> {
        (AddressFamily::KNOWN.iter())
            .map(|(family, _)| *family)
            .filter(|f| constrains(*f))
    }

    /// Peer `id` has said all that it had to say at first, or was waited for long
    /// enough: it is sent its routes.
    pub(crate) fn members_heard(&mut self, id: PeerId, now: Instant, out: &mut impl Sink) {
        let Some(m) = self.s.peer_mut(id).members.as_mut().filter(|m| m.awaited) else {
            return;
        };
        m.awaited = false;
        let addr = self.s.peer(id).info.addr;
        self.awaited.retain(|a| !a.is(addr, FAMILY));
        for family in Rib::constrained() {
            if self.can_advertise(id, family) {
                self.send_table(id, Walk::first(family), now, out);
            }
        }
    }

    /// The membership routes of every peer may have changed.
    pub(crate) fn follow_all_members(&mut self, now: Instant, out: &mut impl Sink) {
        for id in self.s.up_ids() {
            self.follow_members(id, now, out);
        }
    }

    /// Those of peer `id` may have changed: send or withdraw the routes for
    /// which that makes a difference.
    pub(crate) fn follow_members(&mut self, id: PeerId, now: Instant, out: &mut impl Sink) {
        let Some(old) = &self.s.peer(id).members else {
            return;
        };
        let mut keys = BTreeSet::new();
        if let Some(table) = self.tables.get(FAMILY) {
            for (object, dest) in table.iter() {
                let theirs = |(r, _): (&Packed, _)| r.peer() == id && !r.is_held();
                if dest.iter().any(theirs) {
                    keys.extend(self.s.cx.names.key(object).map(|(_, key)| key.into()));
                }
            }
        }
        if keys == old.keys {
            return;
        }
        let new = Members::of(keys, old.awaited);
        let old = self.s.peer_mut(id).members.replace(Box::new(new.clone()));
        // invariant: looked at above.
        let old = *old.unwrap();
        self.s.tick(now);
        for family in Rib::constrained() {
            if !self.can_advertise(id, family) {
                continue;
            }
            let paths = self.s.peer(id).info.path_limit(family).is_some();
            let mut batch = Batch::default();
            for (object, dest) in self.tables.get(family).iter().flat_map(|t| t.iter()) {
                let mut routes = dest.iter().map(|(r, _)| self.s.pool().attrs(r));
                if routes.all(|a| old.wants(a) == new.wants(a)) {
                    continue;
                }
                if paths {
                    (self.s).sync_paths(id, family, object, Some(dest), Sync::Change, &mut batch);
                    continue;
                }
                let before = Exporting {
                    members: Some(&old),
                    ..self.s.exporting()
                };
                let best = self.s.best(dest);
                let before = self.s.exported(before, family, object, best.as_ref(), id);
                let by = self.s.exporting();
                let after = self.s.exported(by, family, object, best.as_ref(), id);
                let change = (before, after);
                (self.s).offer(id, (family, object), change, Some(dest), &mut batch);
            }
            self.s.send(id, family, batch, out);
        }
    }
}
