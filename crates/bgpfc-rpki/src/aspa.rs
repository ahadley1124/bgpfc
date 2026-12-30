//! ASPA records, and what they say about the `AS_PATH` of a route.
//!
//! An ASPA (Autonomous System Provider Authorization) names the providers
//! of one AS, its customer. An `AS_PATH` is plausible if it climbs from
//! the origin through providers, crosses at most one hop between the tops,
//! and descends to us through customers; [`AspaSet::verify`] looks for a
//! hop that the records rule out.
//!
//! An AS without a record says nothing: a hop from it is neither
//! authorized nor ruled out, and a path is [`AspaState::Unknown`] as long
//! as only such hops keep it from being valid. That is the common case,
//! since few ASes have a record, and it is no fault of the route.
//!
//! Implements: draft-ietf-sidrops-aspa-verification-29 §5.2 (the path
//! without repeated ASNs), §5.3 (the provider authorization function),
//! §5.4 (the bounds of the ramps), §5.5 and §5.6 (the upstream and
//! downstream procedures), §6.2 and §6.3 (which procedure for which
//! neighbor); draft-ietf-sidrops-8210bis-32 §5.12 (what a record may
//! hold). Both are Internet-Drafts, not RFCs.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use bgpfc_wire::as_path::{AsPath, SegmentType};
use bgpfc_wire::role::Role;
use bgpfc_wire::types::Asn;

use crate::state::AspaState;

/// One Validated ASPA Payload: an AS and all its providers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Aspa {
    customer: Asn,
    providers: Arc<[Asn]>,
}

/// Why a provider list is no ASPA (8210bis-32 §5.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AspaError {
    /// "contain at least one Provider ASN".
    NoProviders,
    /// "list the Provider ASNs in increasing numerical order", and "not
    /// include duplicate Provider ASNs".
    NotIncreasing,
    /// "not include AS0 alongside other Provider ASNs".
    As0AmongOthers,
    /// "not include the Customer ASN as one of the Provider ASNs".
    OwnProvider,
}

impl fmt::Display for AspaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AspaError::NoProviders => "no provider",
            AspaError::NotIncreasing => "providers not in increasing order",
            AspaError::As0AmongOthers => "AS0 among other providers",
            AspaError::OwnProvider => "the customer is its own provider",
        })
    }
}

impl std::error::Error for AspaError {}

impl Aspa {
    /// The record of `customer` with `providers`, which must be as
    /// 8210bis-32 §5.12 has them: at least one, increasing, none twice,
    /// not the customer, and AS 0 only by itself, for an AS that has no
    /// provider (aspa-verification-29 §4, an "AS0 ASPA").
    ///
    /// # Errors
    /// The rule the list breaks.
    pub fn new(customer: Asn, providers: Vec<Asn>) -> Result<Aspa, AspaError> {
        if providers.is_empty() {
            return Err(AspaError::NoProviders);
        }
        if providers.windows(2).any(|w| w[0] >= w[1]) {
            return Err(AspaError::NotIncreasing);
        }
        if providers.len() > 1 && providers[0] == Asn(0) {
            return Err(AspaError::As0AmongOthers);
        }
        if providers.binary_search(&customer).is_ok() {
            return Err(AspaError::OwnProvider);
        }
        Ok(Aspa {
            customer,
            providers: providers.into(),
        })
    }

    /// The AS the record is about.
    #[must_use]
    pub const fn customer(&self) -> Asn {
        self.customer
    }

    /// Its providers, in increasing order; AS 0 alone for none.
    #[must_use]
    pub fn providers(&self) -> &[Asn] {
        &self.providers
    }
}

impl fmt::Display for Aspa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} =>", self.customer)?;
        for p in self.providers.iter() {
            write!(f, " {p}")?;
        }
        Ok(())
    }
}

/// Which way a path to us must run (aspa-verification-29 §5.5, §5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathDirection {
    /// From a customer, a lateral peer, or a route server or its client:
    /// up all the way (§5.5).
    Upstream,
    /// From a provider: up, and down again (§5.6).
    Downstream,
}

impl PathDirection {
    /// The procedure for the routes of an external neighbor towards which
    /// the local AS has `role` (aspa-verification-29 §6.3: "The BGP Roles
    /// facilitate automating the use of the above-described `AS_PATH`
    /// verification procedures"). `None` for a role that says neither.
    #[must_use]
    pub const fn for_local_role(role: Role) -> Option<PathDirection> {
        match role {
            Role::Customer => Some(PathDirection::Downstream),
            Role::Provider | Role::Peer | Role::RouteServer | Role::RouteServerClient => {
                Some(PathDirection::Upstream)
            }
            Role::Unknown(_) => None,
        }
    }
}

/// What the records say of one AS as the provider of another
/// (aspa-verification-29 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Authorization {
    /// The customer has no record.
    NoAttestation,
    /// The customer's record names the AS: a provider, or a route server
    /// that puts its AS in the path.
    Provider,
    /// The customer's record does not name the AS.
    NotProvider,
}

/// The ASPA records of a cache, one per customer AS. A record's providers
/// are shared between a set and its clones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AspaSet {
    customers: HashMap<Asn, Arc<[Asn]>>,
}

impl AspaSet {
    /// A set with no record: every path is Unknown, or Valid where no hop
    /// needs one.
    #[must_use]
    pub fn new() -> AspaSet {
        AspaSet::default()
    }

    /// Number of records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.customers.len()
    }

    /// Whether there is no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.customers.is_empty()
    }

    /// The providers the record of `customer` names, if it has one.
    #[must_use]
    pub fn providers(&self, customer: Asn) -> Option<&[Asn]> {
        self.customers.get(&customer).map(|p| &**p)
    }

    /// Add a record, in place of the one its customer had (8210bis-32
    /// §5.12: an announcement "replaces the previous one"). Whether the set
    /// changed.
    pub fn insert(&mut self, aspa: Aspa) -> bool {
        let Aspa {
            customer,
            providers,
        } = aspa;
        if self.providers(customer) == Some(&*providers) {
            return false;
        }
        self.customers.insert(customer, providers);
        true
    }

    /// Add the providers of `aspa` to those that its customer has.
    pub fn add(&mut self, aspa: &Aspa) {
        let there = self.providers(aspa.customer).unwrap_or_default();
        let mut all = [there, &aspa.providers].concat();
        all.sort_unstable();
        all.dedup();
        // AS 0 stands by itself, for none.
        if all.len() > 1 {
            all.retain(|p| *p != Asn(0));
        }
        self.customers.insert(aspa.customer, all.into());
    }

    /// Remove the record of `customer`; whether there was one.
    pub fn remove(&mut self, customer: Asn) -> bool {
        self.customers.remove(&customer).is_some()
    }

    /// Every record, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = Aspa> + '_ {
        self.customers.iter().map(|(customer, providers)| Aspa {
            customer: *customer,
            providers: Arc::clone(providers),
        })
    }

    /// Whether `provider` is an attested provider of `customer`
    /// (aspa-verification-29 §5.3, `authorized(AS x, AS y)`).
    #[must_use]
    pub fn authorized(&self, customer: Asn, provider: Asn) -> Authorization {
        match self.customers.get(&customer) {
            None => Authorization::NoAttestation,
            Some(providers) if providers.binary_search(&provider).is_ok() => {
                Authorization::Provider
            }
            Some(_) => Authorization::NotProvider,
        }
    }

    /// Verify the `AS_PATH` of a route from an external neighbor
    /// (aspa-verification-29 §5.5, §5.6). Never [`AspaState::Disabled`].
    ///
    /// The caller has checked that the path starts with the neighbor's AS,
    /// unless we are the client of a route server (step 2 of both
    /// procedures; RFC 4271 §6.3), as §5.1 asks: "they MUST be applied
    /// prior to ASPA verification".
    #[must_use]
    pub fn verify<W: AsRef<[u32]>>(&self, path: &AsPath<W>, direction: PathDirection) -> AspaState {
        verify(path, direction, |customer, provider| {
            self.authorized(customer, provider)
        })
    }

    /// [`AspaSet::verify`] with the records of `other` too, as if one set had the providers of both
    /// ([`AspaSet::add`]).
    #[must_use]
    pub fn verify_with<W: AsRef<[u32]>>(
        &self,
        other: &AspaSet,
        path: &AsPath<W>,
        direction: PathDirection,
    ) -> AspaState {
        verify(path, direction, |customer, provider| {
            self.authorized_with(other, customer, provider)
        })
    }

    /// [`AspaSet::authorized`] with the records of `other` too.
    fn authorized_with(&self, other: &AspaSet, customer: Asn, provider: Asn) -> Authorization {
        let both = [self, other].map(|set| set.authorized(customer, provider));
        match both {
            [a, Authorization::NoAttestation] => a,
            [Authorization::NoAttestation, b] => b,
            // AS 0 stands by itself, for none: another one's providers count.
            [Authorization::Provider, Authorization::Provider] => Authorization::Provider,
            _ if provider == Asn(0) => Authorization::NotProvider,
            [Authorization::Provider, _] | [_, Authorization::Provider] => Authorization::Provider,
            _ => Authorization::NotProvider,
        }
    }
}

/// The procedures of aspa-verification-29 §5.5 and §5.6, `authorized` being what §5.3 calls so.
fn verify<W: AsRef<[u32]>>(
    path: &AsPath<W>,
    direction: PathDirection,
    authorized: impl Fn(Asn, Asn) -> Authorization,
) -> AspaState {
    // §5.5, §5.6 step 3: "If the AS_PATH has an AS_SET, then the
    // procedure halts with the outcome "Invalid"." Confederation
    // segments have no place in a path from another AS either
    // (RFC 5065 §5).
    if path.segments().any(|s| s.kind != SegmentType::Sequence) {
        return AspaState::Invalid;
    }
    // §5.2: AS(N) .. AS(1), "after removing consecutive duplicate
    // ASNs", so that prepending is no hop.
    // In place: this is asked for every path, and few are longer.
    let mut short = [Asn(0); 32];
    let mut long = Vec::new();
    let mut n = 0;
    for asn in path.asns() {
        if n > 0 && long.last().unwrap_or(&short[(n - 1) % short.len()]) == &asn {
            continue;
        }
        if n == short.len() {
            long.extend(short);
        }
        if n < short.len() {
            short[n] = asn;
        } else {
            long.push(asn);
        }
        n += 1;
    }
    let hops = if long.is_empty() {
        &short[..n]
    } else {
        &long[..]
    };
    // Step 1: "If the AS_PATH is empty, ... "Invalid"."
    if n == 0 {
        return AspaState::Invalid;
    }
    // §5.4: the up-ramp runs from the origin, the last of `hops`,
    // towards us, the down-ramp from the neighbor, the first, away.
    let up = ramp(hops.iter().rev(), &authorized);
    let down = match direction {
        // §5.5: "max_down_ramp and min_down_ramp are set to 0".
        PathDirection::Upstream => Ramp { min: 0, max: 0 },
        PathDirection::Downstream => ramp(hops.iter(), &authorized),
    };
    if up.max + down.max < n {
        AspaState::Invalid
    } else if up.min + down.min < n {
        AspaState::Unknown
    } else {
        AspaState::Valid
    }
}

/// The bounds on the length of the ramp that climbs along `hops`
/// (aspa-verification-29 §5.4): it certainly goes on while each AS is
/// an attested provider of the one before, and may go on until one is
/// attested not to be.
fn ramp<'a>(
    hops: impl Iterator<Item = &'a Asn>,
    authorized: impl Fn(Asn, Asn) -> Authorization,
) -> Ramp {
    let mut len = 0;
    let mut min = None;
    let mut below: Option<Asn> = None;
    for &asn in hops {
        if let Some(customer) = below {
            match authorized(customer, asn) {
                Authorization::Provider => {}
                Authorization::NoAttestation => min = min.or(Some(len)),
                Authorization::NotProvider => {
                    return Ramp {
                        min: min.unwrap_or(len),
                        max: len,
                    };
                }
            }
        }
        below = Some(asn);
        len += 1;
    }
    Ramp {
        min: min.unwrap_or(len),
        max: len,
    }
}

/// The least and the most ASes a ramp can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ramp {
    min: usize,
    max: usize,
}

impl FromIterator<Aspa> for AspaSet {
    fn from_iter<I: IntoIterator<Item = Aspa>>(iter: I) -> AspaSet {
        let mut set = AspaSet::new();
        for aspa in iter {
            set.insert(aspa);
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use bgpfc_wire::as_path::AsPathSegment;

    use super::PathDirection::{Downstream, Upstream};
    use super::*;
    use crate::state::AspaState::{Invalid, Unknown, Valid};

    fn aspa(customer: u32, providers: &[u32]) -> Aspa {
        Aspa::new(Asn(customer), providers.iter().copied().map(Asn).collect()).unwrap()
    }

    fn set(records: &[(u32, &[u32])]) -> AspaSet {
        records.iter().map(|(c, p)| aspa(*c, p)).collect()
    }

    fn path(asns: &[u32]) -> AsPath {
        AsPath::sequence(&asns.iter().copied().map(Asn).collect::<Vec<_>>())
    }

    #[test]
    fn provider_lists_are_as_the_draft_has_them() {
        let new = |providers: &[u32]| {
            Aspa::new(Asn(5), providers.iter().copied().map(Asn).collect()).map(|a| a.to_string())
        };
        assert_eq!(new(&[1, 7]).unwrap(), "AS5 => AS1 AS7");
        assert_eq!(new(&[0]).unwrap(), "AS5 => AS0");
        assert_eq!(new(&[]), Err(AspaError::NoProviders));
        assert_eq!(new(&[7, 1]), Err(AspaError::NotIncreasing));
        assert_eq!(new(&[7, 7]), Err(AspaError::NotIncreasing));
        assert_eq!(new(&[0, 7]), Err(AspaError::As0AmongOthers));
        assert_eq!(new(&[1, 5]), Err(AspaError::OwnProvider));
    }

    /// §5.3, Figure 2.
    #[test]
    fn authorization_tells_no_record_from_a_record_without_the_as() {
        let s = set(&[(1, &[2]), (3, &[0])]);
        assert_eq!(s.authorized(Asn(1), Asn(2)), Authorization::Provider);
        assert_eq!(s.authorized(Asn(1), Asn(3)), Authorization::NotProvider);
        assert_eq!(s.authorized(Asn(2), Asn(1)), Authorization::NoAttestation);
        assert_eq!(s.authorized(Asn(3), Asn(1)), Authorization::NotProvider);
    }

    /// §5.5: each step, over the customer chain 1 -> 2 -> 3.
    #[test]
    fn upstream_paths_climb_all_the_way() {
        let s = set(&[(1, &[2]), (2, &[3])]);
        for (p, expected) in [
            (path(&[]), Invalid),
            // An origin next to us has no hop to check.
            (path(&[9]), Valid),
            (path(&[3, 2, 1]), Valid),
            // Prepending is no hop.
            (path(&[3, 3, 2, 1, 1, 1]), Valid),
            // 4 has no record, and neither does 3.
            (path(&[4, 3, 2, 1]), Unknown),
            (path(&[5, 4]), Unknown),
            // 9 is no provider of 2, whoever is above.
            (path(&[9, 2, 1]), Invalid),
            (path(&[8, 9, 2, 1]), Invalid),
            // Down is not up: 2 learned it from its provider 3.
            (path(&[2, 3]), Unknown),
            (path(&[1, 2, 3]), Invalid),
        ] {
            assert_eq!(s.verify(&p, Upstream), expected, "{p:?}");
        }
    }

    /// §5.6 and Figure 1: up, across and down.
    #[test]
    fn downstream_paths_may_come_down_again() {
        // 1 -> 2 -> 3 and 6 -> 5 -> 4; 3 and 4 are peers without providers.
        let s = set(&[
            (1, &[2]),
            (2, &[3]),
            (3, &[0]),
            (4, &[0]),
            (5, &[4]),
            (6, &[5]),
        ]);
        for (p, expected) in [
            (path(&[]), Invalid),
            (path(&[9]), Valid),
            (path(&[6, 5, 4, 3, 2, 1]), Valid),
            (path(&[6, 5, 4, 3, 3, 3, 2, 1]), Valid),
            (path(&[3, 2, 1]), Valid),
            // Down all the way: from the top to us.
            (path(&[6, 5, 4]), Valid),
            // Two hops across: 7 is between the tops, with no record, and
            // neither 3 nor 4 has it as a provider.
            (path(&[5, 4, 7, 3, 2]), Invalid),
            // A leak: 2 got it from its provider 3 and gave it to 9.
            (path(&[9, 2, 3]), Unknown),
            (path(&[6, 2, 3, 4]), Invalid),
        ] {
            assert_eq!(s.verify(&p, Downstream), expected, "{p:?}");
        }
    }

    /// Unknown is what an RPKI with few ASPAs gives, never Invalid.
    #[test]
    fn without_records_no_path_is_invalid() {
        let s = AspaSet::new();
        for direction in [Upstream, Downstream] {
            assert_eq!(s.verify(&path(&[1]), direction), Valid);
            assert_eq!(s.verify(&path(&[4, 3, 2, 1]), direction), Unknown);
        }
        // §5.4: two ASes are never further apart than one hop.
        assert_eq!(s.verify(&path(&[2, 1]), Upstream), Unknown);
        assert_eq!(s.verify(&path(&[2, 1]), Downstream), Valid);
    }

    #[test]
    fn a_path_with_another_segment_is_invalid() {
        let s = AspaSet::new();
        for kind in [
            SegmentType::Set,
            SegmentType::ConfedSequence,
            SegmentType::ConfedSet,
        ] {
            let p = AsPath::from_segments(&[
                AsPathSegment {
                    kind: SegmentType::Sequence,
                    asns: vec![Asn(2)],
                },
                AsPathSegment {
                    kind,
                    asns: vec![Asn(1)],
                },
            ]);
            assert_eq!(s.verify(&p, Downstream), Invalid);
        }
    }

    #[test]
    fn a_record_replaces_the_one_before() {
        let mut s = AspaSet::new();
        assert!(s.insert(aspa(1, &[2])));
        assert!(!s.insert(aspa(1, &[2])));
        assert!(s.insert(aspa(1, &[2, 3])));
        assert_eq!(s.len(), 1);
        assert_eq!(s.providers(Asn(1)), Some(&[Asn(2), Asn(3)][..]));
        assert_eq!(s.iter().collect::<Vec<_>>(), [aspa(1, &[2, 3])]);
        assert!(s.remove(Asn(1)));
        assert!(!s.remove(Asn(1)));
        assert!(s.is_empty());
    }

    /// §5.5, §5.6: "received from a Customer or Peer, or ... by an RS from
    /// an RS-client, or ... by an RS-client from an RS" is upstream, "from a
    /// Provider" downstream.
    #[test]
    fn the_local_role_gives_the_direction() {
        for (role, expected) in [
            (Role::Provider, Some(Upstream)),
            (Role::Peer, Some(Upstream)),
            (Role::RouteServer, Some(Upstream)),
            (Role::RouteServerClient, Some(Upstream)),
            (Role::Customer, Some(Downstream)),
            (Role::Unknown(9), None),
        ] {
            assert_eq!(PathDirection::for_local_role(role), expected, "{role}");
        }
    }
}
