//! The graceful shutdown of sessions with external peers: what the RIB adds
//! to policy for a peer whose session is about to go, so that everyone
//! moves off the paths through it before they are withdrawn.
//!
//! Implements: RFC 8326 §4.2, both of the initiator's steps before the
//! session closes. "tags the paths propagated over the session with the
//! `GRACEFUL_SHUTDOWN` community" after export policy, so that no policy can
//! leave it out, and "tags the paths received over the session with the
//! `GRACEFUL_SHUTDOWN` community and sets `LOCAL_PREF` to a low value" after
//! import policy: 0, the value §4 recommends. The routes are sent and
//! decided again when a peer starts or stops draining, paced like any other
//! change (RFC 4271 §9.2.1.1). When the session closes is the caller's
//! business.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use bgpfc_rpki::{RovState, ValidationSource};
use bgpfc_wire::community::Community;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::attr_set::AttrSet;
use crate::walk::Before;
use crate::{
    Checks, Egress, ForKernel, Imported, PathAttrs, PeerInfo, PeerKind, Policies, Rib, Sink,
    Verdict,
};

/// The operator's policies, and the peers being drained on top of them.
pub(crate) struct Local {
    policies: Arc<dyn Policies>,
    draining: BTreeSet<IpAddr>,
}

impl Local {
    /// `policies`, with no peer being drained.
    pub(crate) fn new(policies: Box<dyn Policies>) -> Local {
        Local {
            policies: Arc::from(policies),
            draining: BTreeSet::new(),
        }
    }

    /// Other policies for the same peers being drained.
    pub(crate) fn with_policies(&self, policies: Box<dyn Policies>) -> Local {
        Local {
            draining: self.draining.clone(),
            ..Local::new(policies)
        }
    }

    /// Whether the session with `peer` is being drained. RFC 8326 §4 is
    /// about EBGP sessions, and an internal peer that found the community on
    /// everything we send it would drain the whole of this router.
    fn drains(&self, peer: &PeerInfo) -> bool {
        !self.draining.is_empty()
            && peer.kind == PeerKind::External
            && self.draining.contains(&peer.addr)
    }
}

/// `verdict` on a route with the attributes `attrs`, `mark`ed if it accepts
/// the route.
fn marked(verdict: Verdict, attrs: &AttrSet, mark: impl FnOnce(&mut PathAttrs)) -> Verdict {
    let mut attrs = match verdict {
        Verdict::Reject => return Verdict::Reject,
        Verdict::Accept => attrs.unpack(),
        Verdict::Modified(a) => *a,
    };
    attrs.normalise();
    attrs.add_community(Community::GRACEFUL_SHUTDOWN);
    mark(&mut attrs);
    Verdict::Modified(attrs.into())
}

impl Policies for Local {
    fn import(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Imported {
        let mut imported = self.policies.import(peer, family, prefix, attrs, rov);
        if self.drains(peer) {
            // RFC 8326 §4: "The RECOMMENDED value is 0."
            imported.verdict = marked(imported.verdict, attrs, |a| a.local_pref = Some(0));
        }
        imported
    }

    fn import_next(
        &self,
        route: (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
        last: &mut Option<usize>,
    ) -> (Option<Verdict>, Option<RovState>, bool) {
        let (peer, family, prefix) = route;
        if self.drains(peer) {
            *last = None;
            let i = self.import(peer, family, prefix, attrs, rov);
            return (Some(i.verdict), i.rov, i.undamped);
        }
        self.policies.import_next(route, attrs, rov, last)
    }

    fn export_next(
        &self,
        route: (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        egress: &Egress<'_>,
        last: &mut Option<usize>,
    ) -> Option<Verdict> {
        let (peer, family, prefix) = route;
        if self.drains(peer) {
            *last = None;
            return Some(self.export_validated(peer, family, prefix, attrs, egress));
        }
        self.policies.export_next(route, attrs, egress, last)
    }

    fn export(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        let verdict = self.policies.export(peer, family, prefix, attrs, rov);
        if self.drains(peer) {
            marked(verdict, attrs, |_| {})
        } else {
            verdict
        }
    }

    fn export_validated(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        egress: &Egress<'_>,
    ) -> Verdict {
        let verdict = (self.policies).export_validated(peer, family, prefix, attrs, egress);
        if self.drains(peer) {
            marked(verdict, attrs, |_| {})
        } else {
            verdict
        }
    }

    fn export_reads_rov(&self, peer: &PeerInfo) -> bool {
        self.policies.export_reads_rov(peer)
    }

    fn import_reads_rov(&self, peer: &PeerInfo) -> bool {
        self.policies.import_reads_rov(peer)
    }

    fn import_checks(&self, peer: &PeerInfo) -> Checks {
        self.policies.import_checks(peer)
    }

    fn export_checks_paths(&self, peer: &PeerInfo) -> bool {
        self.policies.export_checks_paths(peer)
    }

    fn kernel_checks(&self) -> Checks {
        self.policies.kernel_checks()
    }

    fn checks_with(&self, source: &Arc<dyn ValidationSource>) {
        self.policies.checks_with(source);
    }

    fn import_tells_apart(&self, peer: &PeerInfo, a: RovState, b: RovState) -> bool {
        self.policies.import_tells_apart(peer, a, b)
    }

    fn asks_ways(&self) -> bool {
        self.policies.asks_ways()
    }

    fn goes(&self, gateway: Option<IpAddr>, interface: Option<&str>) {
        self.policies.goes(gateway, interface);
    }

    fn names(&self, family: AddressFamily, key: &[u8]) {
        self.policies.names(family, key);
    }

    fn crosses(
        &self,
        source: u16,
        from: IpAddr,
        to: (AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        self.policies.crosses(source, from, to, attrs, rov)
    }

    fn igps(&self) -> usize {
        self.policies.igps()
    }

    fn for_igp(
        &self,
        igp: usize,
        from: IpAddr,
        to: (AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
    ) -> Option<crate::igp::Told> {
        self.policies.for_igp(igp, from, to, attrs, rov)
    }

    fn for_kernel(
        &self,
        from: IpAddr,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> ForKernel {
        self.policies.for_kernel(from, family, prefix, attrs, rov)
    }

    fn filters_kernel(&self) -> bool {
        self.policies.filters_kernel()
    }

    fn direct(&self, prefix: Prefix, addr: IpAddr, name: &str, is_lit: bool) -> Option<u16> {
        self.policies.direct(prefix, addr, name, is_lit)
    }

    fn as_in_bird(&self) -> bool {
        self.policies.as_in_bird()
    }

    fn exports_alike(&self, a: &PeerInfo, b: &PeerInfo) -> bool {
        self.drains(a) == self.drains(b) && self.policies.exports_alike(a, b)
    }
}

impl Rib {
    /// Drain the sessions with the external peers in `peers`, and no
    /// others (RFC 8326 §4.2). A peer that joins the set is sent its routes
    /// again with the `GRACEFUL_SHUTDOWN` community, and those it sent are
    /// used with it and with `LOCAL_PREF` 0; one that leaves it, without
    /// again. The peers need not be up: the set applies to their next
    /// sessions, and outlives [`Rib::set_policies`]. Internal peers in it
    /// change nothing.
    pub fn set_draining(&mut self, peers: BTreeSet<IpAddr>, now: Instant, out: &mut impl Sink) {
        let current = &self.s.cx.policies;
        let changed: Vec<IpAddr> = current
            .draining
            .symmetric_difference(&peers)
            .copied()
            .filter(|addr| {
                self.peer(*addr)
                    .is_some_and(|p| p.kind == PeerKind::External)
            })
            .collect();
        let new = Arc::new(Local {
            policies: Arc::clone(&current.policies),
            draining: peers,
        });
        let old = std::mem::replace(&mut self.s.cx.policies, new);
        self.s.regroup();
        let past = Before {
            policies: old,
            validation: Arc::clone(&self.s.cx.validation),
        };
        self.export_again(&past, &changed, now, out);
        self.import_again(&changed, false, now, out);
    }
}
