//! A reply to a query, held apart from the committed data until its End
//! of Data arrives, so that the RIB never sees half a reply (issue #58).
//!
//! A reply can hold no more VRPs than the session's
//! [`max_vrps`](super::Config::max_vrps), and no more ASPA records and
//! providers together than that number: a cache that has gone wrong,
//! or anyone on the unprotected transport of RFC 8210 §9, cannot make the
//! router's memory grow without bound.
//!
//! Implements: RFC 8210 §5.1 (a withdrawal deletes the record with the
//! same {Prefix, Len, Max-Len, ASN}), §5.3 (a reply to a Serial Query is
//! the changes since the router's serial), §5.5 (a reply to a Reset Query
//! only announces), §5.6 (one record per tuple; Duplicate Announcement
//! Received), §12 (codes 1, 6 and 7);
//! draft-ietf-sidrops-8210bis-32 §5.12 (an announced ASPA replaces the
//! record of its customer, a withdrawal removes it).

use std::collections::HashMap;
use std::sync::Arc;

use bgpfc_rpki::{
    AffectedPrefixes, Aspa, AspaSet, RouterKey, RouterKeys, ValidationData, Vrp, VrpSet,
};
use bgpfc_wire::types::Asn;

use crate::error::ErrorCode;
use crate::pdu::{AspaChange, Version};

/// The payload of a reply received so far.
#[derive(Clone, Debug)]
pub(super) struct Staging {
    /// Its Prefix PDUs.
    pub(super) vrps: StagedVrps,
    /// Its ASPA PDUs.
    aspas: StagedAspas,
    /// Its Router Key PDUs: for each key that is there where it was not in the committed data,
    /// or the other way round, whether it is.
    keys: HashMap<RouterKey, bool>,
    /// How many keys there are in the set the reply leads to.
    key_count: usize,
}

/// The ASPA records of a reply received so far.
#[derive(Clone, Debug)]
enum StagedAspas {
    /// The session is of a version without ASPA.
    None,
    /// In a reply to a Reset Query, all of them; in a reply to a Serial
    /// Query, for each customer it names the record it leaves it with.
    /// Announcing replaces, so nothing need be remembered of the order.
    Changes {
        /// By customer; `None` once withdrawn.
        records: HashMap<Asn, Option<Aspa>>,
        /// Records and providers in the set the reply leads to.
        size: usize,
    },
}

/// The VRPs of a reply received so far.
#[derive(Clone, Debug)]
pub(super) enum StagedVrps {
    /// A reply to a Reset Query: the cache's whole data set, built up from
    /// nothing (RFC 8210 §5.4, §5.5).
    Full(VrpSet),
    /// A reply to a Serial Query (RFC 8210 §5.3). The committed set itself
    /// is left alone, so that a reply which fails half-way costs nothing to
    /// drop, and one that changes nothing costs no copy of the set.
    Delta {
        /// For each VRP whose presence the reply has changed from the
        /// committed set's, whether it is present. A VRP the reply brings
        /// back to how the committed set has it leaves the map, which so
        /// holds at most the committed set and the cap.
        changes: HashMap<Vrp, bool>,
        /// VRPs in the set the reply leads to.
        len: usize,
    },
    /// A reply to a Serial Query whose base, the committed data, expired
    /// while the reply was under way. There is nothing to apply it to.
    Discard,
}

/// Why a Prefix PDU cannot be applied: the Error Code to report and what
/// was wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Rejected {
    /// The Error Code of the Error Report.
    pub(super) code: ErrorCode,
    /// The diagnostic text, before the record.
    pub(super) reason: &'static str,
}

/// RFC 8210 §12 code 7: "The received PDU has Flag=1, but a matching
/// record ... is already active in the router." §5.6: the router "SHOULD
/// raise a Duplicate Announcement Received error".
const DUPLICATE: Rejected = Rejected {
    code: ErrorCode::DuplicateAnnouncementReceived,
    reason: "duplicate announcement",
};

/// RFC 8210 §12 code 6: "The received PDU has Flag=0, but a matching
/// record ... does not exist in the receiver's database."
const UNKNOWN: Rejected = Rejected {
    code: ErrorCode::WithdrawalOfUnknownRecord,
    reason: "withdrawal of an unknown record",
};

/// RFC 8210 §12 code 1: "The party reporting the error experienced some
/// kind of internal error unrelated to protocol operation (ran out of
/// memory, ...)". The cache did nothing the protocol forbids; the router
/// has no room for more.
const TOO_MANY: Rejected = Rejected {
    code: ErrorCode::InternalError,
    reason: "the data set would exceed the router's maximum of records",
};

/// The octets that a public key may have: a PDU has room for 64 KiB, and the bound on records is to
/// be one on memory too. That of the algorithm that there is has 91 (RFC 8608 §3.1).
const LONGEST_KEY: usize = 1024;

/// What is longer than [`LONGEST_KEY`].
const TOO_LONG: Rejected = Rejected {
    code: ErrorCode::InternalError,
    reason: "a public key longer than the router takes",
};

/// RFC 8210 §5.5: in a reply to a Reset Query "the withdraw/announce
/// field in the payload PDUs MUST have the value 1 (announce)". No other
/// code of §12 covers a withdrawal there, so it is Corrupt Data, "corrupt
/// in a manner not specified by another error code".
const WITHDRAWAL_IN_RESET: Rejected = Rejected {
    code: ErrorCode::CorruptData,
    reason: "withdrawal in a reply to a Reset Query",
};

impl Staging {
    /// A reply to a Reset Query in a session of `version`.
    pub(super) fn full(version: Version) -> Staging {
        Staging {
            vrps: StagedVrps::Full(VrpSet::new()),
            aspas: StagedAspas::new(version, None),
            keys: HashMap::new(),
            key_count: 0,
        }
    }

    /// A reply to a Serial Query that updates `base`, the committed data.
    pub(super) fn delta(version: Version, base: Option<&ValidationData>) -> Staging {
        Staging {
            vrps: StagedVrps::Delta {
                changes: HashMap::new(),
                len: base.map_or(0, |b| b.vrps.len()),
            },
            aspas: StagedAspas::new(version, base.and_then(|b| b.aspas.as_deref())),
            keys: HashMap::new(),
            key_count: base.map_or(0, |b| b.keys.len()),
        }
    }

    /// A reply to a Serial Query whose base is gone.
    pub(super) fn discard() -> Staging {
        Staging {
            vrps: StagedVrps::Discard,
            aspas: StagedAspas::None,
            keys: HashMap::new(),
            key_count: 0,
        }
    }

    /// Apply one Router Key PDU to `base`, the committed data a Serial reply updates. RFC 8210
    /// §5.10: "The cache server MUST ensure that it has told the router client to have one and
    /// only one Router Key PDU for a unique {SKI, ASN, Subject Public Key} at any one point in
    /// time." `max` bounds the keys of the resulting set.
    pub(super) fn apply_key(
        &mut self,
        announce: bool,
        key: &RouterKey,
        base: Option<&ValidationData>,
        max: usize,
    ) -> Result<(), Rejected> {
        let full = matches!(self.vrps, StagedVrps::Full(_));
        let in_base = !full && base.is_some_and(|b| b.keys.contains(key));
        let present = self.keys.get(key).copied().unwrap_or(in_base);
        match (announce, present) {
            (true, _) if key.spki.len() > LONGEST_KEY => return Err(TOO_LONG),
            (false, _) if full => return Err(WITHDRAWAL_IN_RESET),
            (true, true) => return Err(DUPLICATE),
            (false, false) => return Err(UNKNOWN),
            (true, false) if self.key_count >= max => return Err(TOO_MANY),
            (true, false) => self.key_count += 1,
            (false, true) => self.key_count = self.key_count.saturating_sub(1),
        }
        if announce == in_base {
            self.keys.remove(key);
        } else {
            self.keys.insert(key.clone(), announce);
        }
        Ok(())
    }

    /// Apply one ASPA PDU to `base`, the committed data a Serial reply
    /// updates. `max` bounds the records and providers of the resulting
    /// set together.
    pub(super) fn apply_aspa(
        &mut self,
        change: &AspaChange,
        base: Option<&ValidationData>,
        max: usize,
    ) -> Result<(), Rejected> {
        let StagedAspas::Changes { records, size } = &mut self.aspas else {
            return Ok(());
        };
        let customer = match change {
            AspaChange::Announce(aspa) => aspa.customer(),
            AspaChange::Withdraw(customer) => *customer,
        };
        let full = matches!(self.vrps, StagedVrps::Full(_));
        let before = match records.get(&customer) {
            Some(staged) => staged.as_ref().map(|a| a.providers().len()),
            None if full => None,
            None => base
                .and_then(|b| b.aspas.as_ref())
                .and_then(|set| set.providers(customer))
                .map(<[Asn]>::len),
        };
        let without = size.saturating_sub(before.map_or(0, |n| n + 1));
        match change {
            AspaChange::Withdraw(_) if full => return Err(WITHDRAWAL_IN_RESET),
            // 8210bis-32 §13 code 6: the "Customer Autonomous System for an
            // ASPA PDU does not exist in the receiver's database".
            AspaChange::Withdraw(_) if before.is_none() => return Err(UNKNOWN),
            AspaChange::Withdraw(_) => {
                *size = without;
                records.insert(customer, None);
            }
            AspaChange::Announce(aspa) => {
                let with = without + 1 + aspa.providers().len();
                if with > max {
                    return Err(TOO_MANY);
                }
                *size = with;
                records.insert(customer, Some(aspa.clone()));
            }
        }
        Ok(())
    }

    /// The data a whole reply leads to from `base`, the committed data,
    /// and what it changes. `None` for a reply that was discarded.
    pub(super) fn finish(self, base: Option<&ValidationData>) -> Option<Finished> {
        let full = matches!(self.vrps, StagedVrps::Full(_));
        let (vrps, affected) = match self.vrps {
            StagedVrps::Discard => return None,
            StagedVrps::Full(set) => {
                // Issue #59: diff the old and new sets, so that only the
                // routes they disagree on are validated again. The first
                // set replaces whatever source the RIB had: every route.
                let affected = match base {
                    Some(old) => AffectedPrefixes::between(&old.vrps, &set),
                    None => AffectedPrefixes::All,
                };
                match base {
                    Some(old) if affected.is_empty() => (Arc::clone(&old.vrps), affected),
                    _ => (Arc::new(set), affected),
                }
            }
            StagedVrps::Delta { changes, .. } => {
                let old = base.map(|b| Arc::clone(&b.vrps)).unwrap_or_default();
                match apply_delta(&old, changes) {
                    Some((set, affected)) => (Arc::new(set), affected),
                    None => (old, AffectedPrefixes::from_vrps([])),
                }
            }
        };
        let old = base.and_then(|b| b.aspas.as_ref());
        let aspas = match self.aspas {
            StagedAspas::None => None,
            StagedAspas::Changes { records, .. } => Some(finish_aspas(records, old, full)),
        };
        let old_keys = base.map(|b| Arc::clone(&b.keys)).unwrap_or_default();
        let keys = finish_keys(self.keys, &old_keys, full);
        Some(Finished {
            // The first set replaces whatever source the RIB had.
            aspa: base.is_none() || aspas.as_ref() != old,
            keys: keys != old_keys,
            data: ValidationData { vrps, aspas, keys },
            affected,
        })
    }
}

/// What a whole reply leads to.
pub(super) struct Finished {
    /// The data.
    pub(super) data: ValidationData,
    /// The routes whose origin validation it may change.
    pub(super) affected: AffectedPrefixes,
    /// Whether the ASPA records changed.
    pub(super) aspa: bool,
    /// Whether the keys of routers changed.
    pub(super) keys: bool,
}

/// The keys that `changes` lead to from `old`, or by themselves if they are all there is.
fn finish_keys(
    changes: HashMap<RouterKey, bool>,
    old: &Arc<RouterKeys>,
    full: bool,
) -> Arc<RouterKeys> {
    if changes.is_empty() && !full {
        return Arc::clone(old);
    }
    let mut set = if full {
        RouterKeys::default()
    } else {
        RouterKeys::clone(old)
    };
    for (key, there) in changes {
        if there {
            set.insert(key);
        } else {
            set.remove(&key);
        }
    }
    if set == **old {
        Arc::clone(old)
    } else {
        Arc::new(set)
    }
}

/// The set `records` lead to from `old`, which is `old` itself if they
/// change nothing. `full` if they are all there is.
fn finish_aspas(
    records: HashMap<Asn, Option<Aspa>>,
    old: Option<&Arc<AspaSet>>,
    full: bool,
) -> Arc<AspaSet> {
    if full {
        let set: AspaSet = records.into_values().flatten().collect();
        return match old {
            Some(old) if **old == set => Arc::clone(old),
            _ => Arc::new(set),
        };
    }
    let mut set = old.map(Arc::clone).unwrap_or_default();
    for (customer, record) in records {
        let differs = record.as_ref().map(Aspa::providers) != set.providers(customer);
        if differs {
            // Clones the committed set once, for the first change.
            let set = Arc::make_mut(&mut set);
            match record {
                Some(aspa) => set.insert(aspa),
                None => set.remove(customer),
            };
        }
    }
    set
}

impl StagedAspas {
    /// No change yet to `base`, in a session of `version`.
    fn new(version: Version, base: Option<&AspaSet>) -> StagedAspas {
        if version < Version::V2 {
            return StagedAspas::None;
        }
        StagedAspas::Changes {
            records: HashMap::new(),
            size: base.map_or(0, |set| set.iter().map(|a| a.providers().len() + 1).sum()),
        }
    }
}

impl StagedVrps {
    /// Apply one Prefix PDU: announce (Flags bit 0 set) or withdraw `vrp`.
    /// `base` is the committed set a Serial reply updates, the one of
    /// [`Staging::delta`]; `max` the most VRPs the resulting set
    /// may hold.
    pub(super) fn apply(
        &mut self,
        announce: bool,
        vrp: Vrp,
        base: Option<&VrpSet>,
        max: usize,
    ) -> Result<(), Rejected> {
        match self {
            StagedVrps::Full(set) => {
                if !announce {
                    return Err(WITHDRAWAL_IN_RESET);
                }
                if set.len() >= max && !set.contains(vrp) {
                    return Err(TOO_MANY);
                }
                if !set.insert(vrp) {
                    return Err(DUPLICATE);
                }
            }
            StagedVrps::Delta { changes, len } => {
                let in_base = base.is_some_and(|b| b.contains(vrp));
                let present = changes.get(&vrp).copied().unwrap_or(in_base);
                // RFC 8210 §5.3 lets a reply withdraw a record and announce
                // it again ("at most one withdrawal followed by at most one
                // announcement"); only announcing what is there, or
                // withdrawing what is not, is an error.
                match (announce, present) {
                    (true, true) => return Err(DUPLICATE),
                    (false, false) => return Err(UNKNOWN),
                    (true, false) if *len >= max => return Err(TOO_MANY),
                    (true, false) => *len += 1,
                    // invariant: `vrp` is present, so `len` counts it.
                    (false, true) => *len = len.saturating_sub(1),
                }
                if announce == in_base {
                    changes.remove(&vrp);
                } else {
                    changes.insert(vrp, announce);
                }
            }
            StagedVrps::Discard => {}
        }
        Ok(())
    }
}

/// The set a Serial reply's `changes` lead to from `base`, and the routes
/// they affect; `None` if the reply changes nothing.
///
/// Only the VRPs whose presence differs from `base` count, so a record
/// withdrawn and announced again affects no route.
fn apply_delta(base: &VrpSet, changes: HashMap<Vrp, bool>) -> Option<(VrpSet, AffectedPrefixes)> {
    let net: Vec<(Vrp, bool)> = changes
        .into_iter()
        .filter(|&(vrp, present)| present != base.contains(vrp))
        .collect();
    if net.is_empty() {
        return None;
    }
    let mut set = base.clone();
    for &(vrp, present) in &net {
        if present {
            set.insert(vrp);
        } else {
            set.remove(vrp);
        }
    }
    let affected = AffectedPrefixes::from_vrps(net.into_iter().map(|(vrp, _)| vrp));
    Some((set, affected))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_CAP: usize = usize::MAX;

    fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
        Vrp::new(prefix.parse().unwrap(), max_len, Asn(asn)).unwrap()
    }

    /// The VRP 10.0.0.0/8-24 of AS `asn`: as many distinct ones as needed.
    fn nth(asn: u32) -> Vrp {
        vrp("10.0.0.0/8", 24, asn)
    }

    /// The VRPs of a reply to a Serial Query that updates `base`.
    fn delta(base: Option<&VrpSet>) -> StagedVrps {
        let base = base.map(|vrps| ValidationData {
            keys: Arc::default(),
            vrps: Arc::new(vrps.clone()),
            aspas: None,
        });
        Staging::delta(Version::V1, base.as_ref()).vrps
    }

    #[test]
    fn a_reset_reply_only_announces_and_never_twice() {
        let a = vrp("192.0.2.0/24", 24, 64_496);
        let mut s = StagedVrps::Full(VrpSet::new());
        assert_eq!(s.apply(true, a, None, NO_CAP), Ok(()));
        assert_eq!(s.apply(true, a, None, NO_CAP), Err(DUPLICATE));
        let b = vrp("2001:db8::/32", 48, 64_497);
        assert_eq!(s.apply(false, b, None, NO_CAP), Err(WITHDRAWAL_IN_RESET));
        // Withdrawing what the reply announced is still a withdrawal in a
        // reply to a Reset Query, not a removal.
        assert_eq!(s.apply(false, a, None, NO_CAP), Err(WITHDRAWAL_IN_RESET));
        let StagedVrps::Full(set) = s else {
            unreachable!()
        };
        assert_eq!(set, [a].into_iter().collect());
    }

    #[test]
    fn a_serial_reply_checks_against_base_and_itself() {
        let a = vrp("192.0.2.0/24", 24, 64_496);
        let b = vrp("2001:db8::/32", 48, 64_497);
        let c = vrp("198.51.100.0/24", 24, 64_498);
        let committed: VrpSet = [a, b].into_iter().collect();
        let base = Some(&committed);
        let mut s = delta(base);
        // Code 7: already in the base.
        assert_eq!(s.apply(true, a, base, NO_CAP), Err(DUPLICATE));
        // Code 6: neither in the base nor announced.
        assert_eq!(s.apply(false, c, base, NO_CAP), Err(UNKNOWN));
        // Withdraw, then announce again: allowed (RFC 8210 §5.3).
        assert_eq!(s.apply(false, a, base, NO_CAP), Ok(()));
        assert_eq!(s.apply(false, a, base, NO_CAP), Err(UNKNOWN));
        assert_eq!(s.apply(true, a, base, NO_CAP), Ok(()));
        assert_eq!(s.apply(true, a, base, NO_CAP), Err(DUPLICATE));
        // A new one, then a withdrawal of it within the same reply.
        assert_eq!(s.apply(true, c, base, NO_CAP), Ok(()));
        assert_eq!(s.apply(false, b, base, NO_CAP), Ok(()));
        let StagedVrps::Delta { changes, len } = s else {
            unreachable!()
        };
        assert_eq!(len, 2);
        let (set, affected) = apply_delta(&committed, changes).unwrap();
        assert_eq!(set, [a, c].into_iter().collect());
        // `a` came back as it was: only b and c changed.
        assert_eq!(
            affected,
            AffectedPrefixes::from_vrps([b, c]),
            "{affected:?}"
        );
    }

    #[test]
    fn a_serial_reply_that_cancels_out_changes_nothing() {
        let a = vrp("192.0.2.0/24", 24, 64_496);
        let base: VrpSet = [a].into_iter().collect();
        let mut s = delta(Some(&base));
        s.apply(false, a, Some(&base), NO_CAP).unwrap();
        s.apply(true, a, Some(&base), NO_CAP).unwrap();
        let StagedVrps::Delta { changes, len } = s else {
            unreachable!()
        };
        assert_eq!(len, 1);
        assert!(changes.is_empty());
        assert!(apply_delta(&base, changes).is_none());
        assert!(apply_delta(&base, HashMap::new()).is_none());
    }

    #[test]
    fn a_discarded_reply_accepts_anything() {
        let a = vrp("192.0.2.0/24", 24, 64_496);
        let mut s = StagedVrps::Discard;
        assert_eq!(s.apply(false, a, None, 0), Ok(()));
        assert_eq!(s.apply(true, a, None, 0), Ok(()));
        assert_eq!(s.apply(true, a, None, 0), Ok(()));
    }

    #[test]
    fn a_reset_reply_holds_at_most_the_cap() {
        let mut s = StagedVrps::Full(VrpSet::new());
        for asn in 0..3 {
            assert_eq!(s.apply(true, nth(asn), None, 3), Ok(()));
        }
        // RFC 8210 §12 code 1, not associated with the PDU.
        assert_eq!(s.apply(true, nth(3), None, 3), Err(TOO_MANY));
        assert_eq!(TOO_MANY.code, ErrorCode::InternalError);
        // A duplicate at the cap is still a duplicate.
        assert_eq!(s.apply(true, nth(0), None, 3), Err(DUPLICATE));
        let StagedVrps::Full(set) = s else {
            unreachable!()
        };
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn a_serial_reply_counts_the_set_it_leads_to() {
        let base: VrpSet = (0..3).map(nth).collect();
        let base = Some(&base);
        let mut s = delta(base);
        // The base fills the cap: a new VRP needs room made first.
        assert_eq!(s.apply(true, nth(10), base, 3), Err(TOO_MANY));
        assert_eq!(s.apply(false, nth(0), base, 3), Ok(()));
        assert_eq!(s.apply(true, nth(10), base, 3), Ok(()));
        assert_eq!(s.apply(true, nth(11), base, 3), Err(TOO_MANY));
        // Bringing back a withdrawn one needs room too.
        assert_eq!(s.apply(true, nth(0), base, 3), Err(TOO_MANY));
        assert_eq!(s.apply(false, nth(10), base, 3), Ok(()));
        assert_eq!(s.apply(true, nth(0), base, 3), Ok(()));
        let StagedVrps::Delta { changes, len } = s else {
            unreachable!()
        };
        assert_eq!(len, 3);
        // Back where it started: nothing is held for it.
        assert!(changes.is_empty(), "{changes:?}");
    }

    #[test]
    fn announcing_and_withdrawing_over_and_over_holds_nothing() {
        // A cache that announces a new VRP and withdraws it again, VRP after
        // VRP, never reaches the cap; the reply must not grow either.
        let base: VrpSet = [nth(0)].into_iter().collect();
        let base = Some(&base);
        let mut s = delta(base);
        for asn in 1..1_000 {
            assert_eq!(s.apply(true, nth(asn), base, 2), Ok(()));
            assert_eq!(s.apply(false, nth(asn), base, 2), Ok(()));
        }
        let StagedVrps::Delta { changes, len } = s else {
            unreachable!()
        };
        assert_eq!(len, 1);
        assert!(changes.is_empty(), "{} held", changes.len());
    }

    fn aspa(customer: u32, providers: &[u32]) -> Aspa {
        Aspa::new(Asn(customer), providers.iter().copied().map(Asn).collect()).unwrap()
    }

    fn put(customer: u32, providers: &[u32]) -> AspaChange {
        AspaChange::Announce(aspa(customer, providers))
    }

    fn drop_of(customer: u32) -> AspaChange {
        AspaChange::Withdraw(Asn(customer))
    }

    fn data(aspas: &[Aspa]) -> ValidationData {
        ValidationData {
            keys: Arc::default(),
            vrps: Arc::default(),
            aspas: Some(Arc::new(aspas.iter().cloned().collect())),
        }
    }

    #[test]
    fn an_aspa_replaces_the_one_before_it() {
        // 8210bis-32 §5.12: no Duplicate Announcement Received here.
        let mut s = Staging::full(Version::V2);
        assert_eq!(s.apply_aspa(&put(1, &[2]), None, NO_CAP), Ok(()));
        assert_eq!(s.apply_aspa(&put(1, &[2, 3]), None, NO_CAP), Ok(()));
        assert_eq!(
            s.apply_aspa(&drop_of(1), None, NO_CAP),
            Err(WITHDRAWAL_IN_RESET)
        );
        let done = s.finish(None).unwrap();
        assert_eq!(done.data, data(&[aspa(1, &[2, 3])]));
        assert!(done.aspa);
    }

    #[test]
    fn a_serial_reply_updates_the_aspas_of_its_base() {
        let base = data(&[aspa(1, &[2]), aspa(5, &[6])]);
        let start = || Staging::delta(Version::V2, Some(&base));
        let mut s = start();
        // Code 6: "Customer Autonomous System for an ASPA PDU does not
        // exist in the receiver's database".
        assert_eq!(s.apply_aspa(&drop_of(9), Some(&base), NO_CAP), Err(UNKNOWN));
        assert_eq!(s.apply_aspa(&drop_of(1), Some(&base), NO_CAP), Ok(()));
        assert_eq!(s.apply_aspa(&drop_of(1), Some(&base), NO_CAP), Err(UNKNOWN));
        assert_eq!(s.apply_aspa(&put(7, &[0]), Some(&base), NO_CAP), Ok(()));
        let done = s.finish(Some(&base)).unwrap();
        assert_eq!(done.data, data(&[aspa(5, &[6]), aspa(7, &[0])]));
        assert!(done.aspa && done.affected.is_empty());

        // One that ends where it began changes nothing, and copies nothing.
        let mut s = start();
        s.apply_aspa(&drop_of(1), Some(&base), NO_CAP).unwrap();
        s.apply_aspa(&put(1, &[2]), Some(&base), NO_CAP).unwrap();
        let done = s.finish(Some(&base)).unwrap();
        assert!(!done.aspa && done.affected.is_empty());
        assert!(Arc::ptr_eq(
            done.data.aspas.as_ref().unwrap(),
            base.aspas.as_ref().unwrap()
        ));
    }

    #[test]
    fn aspas_and_their_providers_are_capped() {
        let base = data(&[aspa(1, &[2, 3])]);
        let base = Some(&base);
        let mut s = Staging::delta(Version::V2, base);
        // The base takes 3 of 5.
        assert_eq!(s.apply_aspa(&put(4, &[5, 6]), base, 5), Err(TOO_MANY));
        assert_eq!(s.apply_aspa(&put(4, &[5]), base, 5), Ok(()));
        // In place of [2, 3], three providers are one too many.
        assert_eq!(s.apply_aspa(&put(1, &[2, 3, 4]), base, 5), Err(TOO_MANY));
        assert_eq!(s.apply_aspa(&put(1, &[2]), base, 5), Ok(()));
        assert_eq!(s.apply_aspa(&put(4, &[5, 6]), base, 5), Ok(()));
        assert_eq!(s.apply_aspa(&drop_of(4), base, 5), Ok(()));
        assert_eq!(s.apply_aspa(&put(7, &[8, 9]), base, 5), Ok(()));
    }

    #[test]
    fn before_version_2_there_are_no_aspas() {
        let old = data(&[aspa(1, &[2])]);
        let done = Staging::full(Version::V1).finish(Some(&old)).unwrap();
        assert_eq!(done.data.aspas, None);
        assert!(done.aspa, "from some records to no verification");
        let done = Staging::full(Version::V1).finish(Some(&done.data)).unwrap();
        assert!(!done.aspa);
        assert!(Staging::discard().finish(Some(&old)).is_none());
    }
}
