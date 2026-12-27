//! Routes with signed paths.
//!
//! The signatures are checked and made outside the RIB, which keeps what came of it with the
//! route: a verdict is an attribute that no neighbor is told of. A route whose verdict changed
//! is judged again, as one is whose origin does.
//!
//! Implements: RFC 8205 §4.1 and §4.2 (what is sent to whom), §5 ("the `BGPsec` speaker MUST rerun
//! validation on all affected UPDATE messages stored in its Adj-RIB-In").

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::bgpsec::{SecurePath, Signed, SignedFamilies, Verdict};
use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::types::{AddressFamily, Asn, PathId};
use bgpfc_wire::update::PeerKind;

use crate::attr_set::AttrSet;
use crate::peer::PeerInfo;
use crate::store::PeerId;
use crate::validation::Rejudge;
use crate::{Rib, Sink};

/// What a session has to do with signed paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathSigning {
    /// The families of the routes that the neighbor takes with them and we send with them.
    pub sends: SignedFamilies,
    /// Routes whose path is found not to be valid are not used.
    pub drops: bool,
}

impl PathSigning {
    /// Whether a route with `attrs` is not to be used.
    ///
    /// Time: O(1).
    pub(crate) fn rejects(self, attrs: &AttrSet) -> bool {
        self.drops && (attrs.signed()).is_some_and(|s| s.verdict == Verdict::NotValid)
    }
}

/// `attrs` with each other verdict on its signed path, if it has one.
///
/// Time: O(a), a the size of the attributes.
pub(crate) fn with_other_verdicts(attrs: &AttrSet) -> impl Iterator<Item = Arc<AttrSet>> + '_ {
    let all = [Verdict::Unverified, Verdict::Valid, Verdict::NotValid];
    let now = attrs.signed().map(|s| s.verdict);
    let others = all
        .into_iter()
        .filter(move |v| now.is_some_and(|now| now != *v));
    others.map(|verdict| {
        let mut other = attrs.unpack();
        if let Some(signed) = &mut other.signed {
            signed.verdict = verdict;
        }
        other.into()
    })
}

/// Whether the neighbor is sent routes of `family` with signed paths.
///
/// Time: O(1).
pub(crate) fn sends(family: AddressFamily, to: &PeerInfo) -> bool {
    to.options.signing.sends.contains(family) && to.options.edge.outer(family) == family
}

/// The signed path that a route goes to `to` with, which came with `signed` and leaves with
/// `path`; `None` if it goes unsigned. `us` is our AS.
///
/// Time: O(a), a the length of the path.
pub(crate) fn sent(
    us: Asn,
    family: AddressFamily,
    signed: Option<Box<Signed>>,
    path: &AsPath,
    to: &PeerInfo,
) -> Option<Box<Signed>> {
    if !sends(family, to) {
        return None;
    }
    let before = signed.as_ref().map(|s| s.path.as_path());
    match to.kind {
        // §4.2: "When sending the route advertisement to an internal BGPsec-speaking peer, the
        // BGPsec_PATH attribute SHALL NOT be modified", so policy must not have changed the path.
        PeerKind::Internal => signed.filter(|_| before.as_ref() == Some(path)),
        PeerKind::Confederation => None,
        PeerKind::External => {
            let before = before.unwrap_or_else(AsPath::empty);
            // §4.1: "If a BGPsec router has received only a non-BGPsec UPDATE message containing
            // the AS_PATH attribute ... then it MUST NOT attach a BGPsec_PATH attribute when it
            // propagates the UPDATE message." So the path is ours alone, or that which was
            // signed, with us in front as often as the route says: "a BGPsec speaker SHOULD
            // produce a single Secure_Path Segment -- with a pCount of k".
            let ours = path.hop_count().checked_sub(before.hop_count())?;
            let grown = path.asns().take(ours).all(|a| a == us)
                && path.asns().skip(ours).eq(before.asns())
                && !path.contains_set();
            let count = u8::try_from(ours).ok().filter(|_| grown)?;
            let none = SecurePath::default();
            let before = signed.as_ref().map_or(&none, |s| &s.path);
            // §4.2: "If the BGPsec speaker does not support the algorithm suites in any of the
            // Signature_Blocks ... MUST NOT propagate the route advertisement with the
            // BGPsec_PATH attribute".
            if signed.is_some() && before.known().is_none() {
                return None;
            }
            let on = before.passed_on(us, count);
            Some(Box::new(on.into()))
        }
    }
}

/// A route in an Adj-RIB-In with a signed path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRoute {
    /// The neighbor that sent it.
    pub peer: IpAddr,
    /// Its family.
    pub family: AddressFamily,
    /// Its destination.
    pub prefix: Prefix,
    /// Its Path Identifier (RFC 7911), 0 without one.
    pub id: PathId,
    /// The path.
    pub path: Arc<SecurePath>,
}

/// What came of checking routes again, by peer, destination and Path Identifier.
pub(crate) type Verdicts = HashMap<(PeerId, Prefix, u32), (Arc<SecurePath>, Verdict)>;

impl Rib {
    /// The routes of external neighbors whose path has an AS that signed with one of `keys`: the
    /// ones that a change of those keys may judge otherwise (RFC 8205 §5).
    ///
    /// Time: O(n), n all routes.
    #[must_use]
    pub fn signed_with(&self, keys: &dyn Fn(Asn, &[u8; 20]) -> bool) -> Vec<SignedRoute> {
        let mut out = Vec::new();
        for (family, table) in self.tables.iter() {
            for (prefix, dest) in table.iter() {
                for (route, id) in dest.iter() {
                    let received = self.s.pool().received(route);
                    let Some(signed) = received.signed() else {
                        continue;
                    };
                    let named = |b: &bgpfc_wire::bgpsec::SignatureBlock| {
                        let by = signed.path.segments.iter().zip(&b.signatures);
                        by.into_iter().any(|(s, x)| keys(s.asn, &x.ski))
                    };
                    let info = &self.s.peer(route.peer()).info;
                    if info.kind == PeerKind::External && signed.path.known().is_some_and(named) {
                        out.push(SignedRoute {
                            peer: info.addr,
                            family,
                            prefix,
                            id: PathId(id),
                            path: Arc::clone(&signed.path),
                        });
                    }
                }
            }
        }
        out
    }

    /// The paths of `routes` were checked again. Those that are still there, with that path, are
    /// judged again where the verdict is another. How many that is.
    ///
    /// Time: O(n log m), n the routes given and m those in the table.
    pub fn verified(
        &mut self,
        routes: Vec<(SignedRoute, Verdict)>,
        now: Instant,
        out: &mut impl Sink,
    ) -> usize {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let mut verdicts = Verdicts::new();
        for (route, verdict) in routes {
            // Up, or gone with its routes kept (RFC 8205 §7.7).
            let Some(peer) = self.s.id(route.peer) else {
                continue;
            };
            match Ipv4Key::new(route.prefix) {
                Some(k) => v4.push(k),
                None => v6.push(route.prefix),
            }
            verdicts.insert((peer, route.prefix, route.id.0), (route.path, verdict));
        }
        v4.sort_unstable();
        v4.dedup();
        v6.sort_unstable();
        v6.dedup();
        let mut scratch = self.scratch.take().unwrap_or_default();
        let tally = self.walk_points(&v4, &v6, Rejudge::Signed(&verdicts), &mut scratch);
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
        tally.routes
    }
}
