//! Property tests: `AspaSet::verify` against the shape of a valid path as
//! draft-ietf-sidrops-aspa-verification-29 §5.2 describes it, found by
//! trying every pair of apexes rather than by the ramp bounds of §5.4.
#![cfg(not(miri))]

use bgpfc_rpki::{Aspa, AspaSet, AspaState, Authorization, PathDirection};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::types::Asn;
use proptest::prelude::*;

/// Records of ASes 1 to 6 whose providers are among 1 to 8: enough that
/// paths over the same ASes meet every answer.
fn records() -> impl Strategy<Value = AspaSet> {
    prop::collection::btree_map(1u32..7, prop::collection::btree_set(1u32..9, 0..4), 0..7).prop_map(
        |m| {
            m.into_iter()
                .map(|(customer, mut providers)| {
                    providers.remove(&customer);
                    if providers.is_empty() {
                        providers.insert(0);
                    }
                    let providers = providers.into_iter().map(Asn).collect();
                    Aspa::new(Asn(customer), providers).unwrap()
                })
                .collect()
        },
    )
}

/// §5.2: "The `AS_PATH` is invalid if apexes of the up-ramp and down-ramp
/// ... are apart by more than one hop; else, it is valid." Whether some
/// pair of apexes at most one hop apart has only hops that `may` be from a
/// customer to its provider below it. `hops` is AS(1), the origin, to AS(N).
fn shaped(hops: &[Asn], direction: PathDirection, may: impl Fn(Asn, Asn) -> bool) -> bool {
    let n = hops.len();
    let up = |k: usize| (1..k).all(|i| may(hops[i - 1], hops[i]));
    // Without a down-ramp the path has no AS on one: AS(N+1), us, is where
    // it would start.
    let down = |l: usize| match direction {
        PathDirection::Upstream => l == n + 1,
        PathDirection::Downstream => l > n || (l..n).all(|j| may(hops[j], hops[j - 1])),
    };
    (1..=n).any(|k| (k..=k + 1).any(|l| up(k) && down(l)))
}

proptest! {
    #[test]
    fn verdicts_match_the_shape_of_the_path(
        set in records(),
        // Some longer than those that are looked at in place.
        asns in prop_oneof![
            prop::collection::vec(1u32..9, 1..8),
            prop::collection::vec(1u32..9, 25..60),
        ],
        up in any::<bool>(),
    ) {
        let direction = if up { PathDirection::Upstream } else { PathDirection::Downstream };
        let path: Vec<Asn> = asns.iter().copied().map(Asn).collect();
        let mut hops = path.clone();
        hops.dedup();
        hops.reverse();
        // §5.4: with every unattested hop taken for one to a provider the
        // path is at its best, with none at its worst.
        let best = shaped(&hops, direction, |c, p| {
            set.authorized(c, p) != Authorization::NotProvider
        });
        let worst = shaped(&hops, direction, |c, p| {
            set.authorized(c, p) == Authorization::Provider
        });
        let expected = match (best, worst) {
            (false, _) => AspaState::Invalid,
            (true, false) => AspaState::Unknown,
            (true, true) => AspaState::Valid,
        };
        prop_assert_eq!(set.verify(&AsPath::sequence(&path), direction), expected);
    }

    /// Two sets asked together are one with the records of both.
    #[test]
    fn two_sets_judge_as_one(
        (own, theirs) in (records(), records()),
        asns in prop::collection::vec(0u32..9, 1..8),
        up in any::<bool>(),
    ) {
        let direction = if up { PathDirection::Upstream } else { PathDirection::Downstream };
        let path = AsPath::sequence(&asns.iter().copied().map(Asn).collect::<Vec<_>>());
        let mut all = theirs.clone();
        own.iter().for_each(|a| all.add(&a));
        prop_assert_eq!(own.verify_with(&theirs, &path, direction), all.verify(&path, direction));
    }

    /// A record can only settle a path: one more never takes a verdict
    /// back to Unknown, and none makes an Invalid path Valid. That is why
    /// an RPKI with few records misjudges nothing.
    #[test]
    fn records_only_settle_verdicts(
        set in records(),
        asns in prop::collection::vec(1u32..9, 1..8),
        gone in 1u32..7,
        up in any::<bool>(),
    ) {
        let direction = if up { PathDirection::Upstream } else { PathDirection::Downstream };
        let path = AsPath::sequence(&asns.iter().copied().map(Asn).collect::<Vec<_>>());
        let all = set.verify(&path, direction);
        let mut fewer = set;
        fewer.remove(Asn(gone));
        let some = fewer.verify(&path, direction);
        prop_assert!(some == all || some == AspaState::Unknown, "{some} then {all}");
    }
}
