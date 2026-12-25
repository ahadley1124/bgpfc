//! What a route came with, made of what policy made of it.

use bgpfc_wire::attribute::{Aggregator, Origin};
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use proptest::prelude::*;

use super::*;
use crate::attr_set::Undo;

fn few<T: std::fmt::Debug>(of: impl Strategy<Value = T>) -> impl Strategy<Value = Box<[T]>> {
    prop::collection::vec(of, 0..4).prop_map(Vec::into_boxed_slice)
}

/// Few values of each, so that two sets have much in common.
fn any_attrs() -> impl Strategy<Value = PathAttrs> {
    let numbers = (
        prop::option::of(0u32..3),
        prop::option::of(0u32..3),
        any::<bool>(),
        prop::option::of(1u32..3),
        any::<bool>(),
    );
    let next_hop = prop::sample::select(vec!["192.0.2.1", "192.0.2.2", "2001:db8::1"]);
    let communities = (
        few((0u32..4).prop_map(Community)),
        few((0u8..4).prop_map(|n| ExtendedCommunity([0, 2, 0, 0, 0, 0, 0, n]))),
        few((0u32..4).prop_map(|n| LargeCommunity {
            global: 1,
            local1: n,
            local2: 0,
        })),
    );
    (
        prop::collection::vec(65_001u32..65_004, 0..5),
        next_hop,
        numbers,
        communities,
    )
        .prop_map(|(path, next_hop, numbers, communities)| {
            let mut a = attrs(&path, next_hop);
            let (med, local_pref, atomic, otc, aggregated) = numbers;
            (a.med, a.local_pref, a.atomic_aggregate) = (med, local_pref, atomic);
            a.otc = otc.map(Asn);
            a.origin = if atomic { Origin::Egp } else { Origin::Igp };
            a.aggregator = aggregated.then(|| Aggregator {
                asn: Asn(65_001),
                address: "192.0.2.9".parse().unwrap(),
            });
            (a.communities, a.ext_communities, a.large_communities) = communities;
            a.normalise();
            a
        })
}

proptest! {
    #[test]
    fn undo_makes_what_was_received(
        received in any_attrs(),
        after in any_attrs(),
        other in any_attrs(),
    ) {
        let [received, after, other] = [received, after, other].map(|a| a.pack());
        let undo = Undo::new(&received, &after);
        prop_assert_eq!(&undo.received(&after), &received);
        prop_assert!(undo.makes(&received, &after));
        prop_assert_eq!(undo.makes(&other, &after), other == received);
        // Nothing of a set that policy left alone.
        prop_assert_eq!(Undo::new(&received, &received).heap_bytes(), size_of::<Undo>());
    }
}
