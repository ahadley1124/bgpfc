//! What a route came with, made of what policy made of it.

use bgpfc_wire::attribute::{Aggregator, Origin, Partial};
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use proptest::prelude::*;

use super::*;
use crate::attr_set::Undo;
use crate::reflection::Reflection;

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
        (0u8..32).prop_map(Partial::from_bits),
    );
    let next_hop = prop::sample::select(vec!["192.0.2.1", "192.0.2.2", "2001:db8::1"]);
    let communities = (
        few(
            prop::sample::select(vec![0, 1, 0xFFFE_FFFF, 0xFFFF_0000, 0xFFFF_FF01])
                .prop_map(Community),
        ),
        few((0u8..4).prop_map(|n| ExtendedCommunity([0, 2, 0, 0, 0, 0, 0, n]))),
        few((0u32..4).prop_map(|n| LargeCommunity {
            global: 1,
            local1: n,
            local2: 0,
        })),
    );
    // What few routes have, and most of these do not either.
    let rare = (
        prop::sample::select(vec![&[][..], &[], &[1], &[2, 3]]),
        prop::option::of(1u32..3),
    );
    (
        prop::collection::vec(65_001u32..65_004, 0..5),
        next_hop,
        numbers,
        communities,
        rare,
    )
        .prop_map(
            |(path, next_hop, numbers, communities, (rest, originator))| {
                let mut a = attrs(&path, next_hop);
                let (med, local_pref, atomic, otc, aggregated, partial) = numbers;
                a.partial = partial;
                (a.med, a.local_pref, a.atomic_aggregate) = (med, local_pref, atomic);
                a.otc = otc.map(Asn);
                a.origin = if atomic { Origin::Egp } else { Origin::Igp };
                a.aggregator = aggregated.then(|| Aggregator {
                    asn: Asn(65_001),
                    address: "192.0.2.9".parse().unwrap(),
                });
                (a.communities, a.ext_communities, a.large_communities) = communities;
                a.nlri_rest = rest.into();
                a.reflection = originator.map(|n| {
                    Box::new(Reflection {
                        originator: RouterId::new(n),
                        ..Reflection::default()
                    })
                });
                a.normalise();
                a
            },
        )
}

/// A set without a `LOCAL_PREF`, as those from other ASes are, takes no more than one with it,
/// and of every four lengths of the path one takes 16 octets less.
#[test]
fn no_local_pref_takes_no_room() {
    let size = |path: u32, local_pref| {
        let mut a = attrs(&(1..=path).collect::<Vec<_>>(), "192.0.2.1");
        a.local_pref = local_pref;
        a.pack().heap_size()
    };
    for from in 1..40 {
        let less = |path| size(path, Some(0)) - size(path, None);
        let mut less: Vec<_> = (from..from + 4).map(less).collect();
        less.sort_unstable();
        assert_eq!(less, [0, 0, 0, 16]);
    }
}

proptest! {
    /// What is packed is there again, and what route selection asks for beside it.
    #[test]
    fn a_set_has_what_was_put_in(a in any_attrs(), b in any_attrs()) {
        let [mut one, other] = [&a, &b].map(|a| a.clone().pack());
        prop_assert_eq!(one.unpack().pack(), one.clone());
        prop_assert_eq!(one == other, one.unpack() == other.unpack());
        prop_assert_eq!((one.med(), one.med_or_0()), (a.med, a.med.unwrap_or(0)));
        prop_assert_eq!(one.first_as(), a.as_path.outside_asns().next());
        prop_assert_eq!(one.local_pref(), a.local_pref);
        prop_assert_eq!((one.next_hop(), one.next_hop_addr()), (a.next_hop, a.next_hop_addr()));
        prop_assert_eq!((one.otc(), one.aggregator()), (a.otc, a.aggregator));
        prop_assert_eq!(one.nlri_rest(), &*a.nlri_rest);
        prop_assert_eq!(one.reflection(), a.reflection.as_deref());
        prop_assert_eq!(one.communities().collect::<Vec<_>>(), a.communities.to_vec());
        // Whether they are alone or with rare attributes, others may have the communities too.
        let has_lists = a.communities.len() + a.ext_communities.len() + a.large_communities.len();
        let lists = Arc::get_mut(&mut one).unwrap().lists_mut().is_some();
        prop_assert_eq!(lists, has_lists > 0);
    }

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
        // Among them those that are asked for of every route.
        for a in [&received, &undo.received(&after)] {
            let all: Vec<_> = a.communities().collect();
            prop_assert_eq!(a.has_well_known(), all.iter().any(|c| c.0 >= 0xFFFF_0000));
            for c in [0, 2, 0xFFFE_FFFF, 0xFFFF_0000, 0xFFFF_0006, 0xFFFF_FF01].map(Community) {
                prop_assert_eq!(a.has_community(c), all.contains(&c));
            }
        }
        // Nothing of a set that policy left alone, and the same for another that it did
        // the same to.
        prop_assert_eq!(Undo::new(&received, &received), Undo::default());
        prop_assert!(!undo.is_alike() || received.exports_as(&after));
        let changed = |a: &AttrSet, path: &[u32]| {
            let mut a = a.unpack();
            a.as_path = AsPath::sequence(&path.iter().map(|n| Asn(*n)).collect::<Vec<_>>());
            let received = a.pack();
            a.local_pref = Some(7);
            a.communities = [&a.communities[..], &[Community(9)]].concat().into();
            Undo::new(&received, &a.pack())
        };
        prop_assert_eq!(changed(&received, &[1, 2]), changed(&received, &[3]));
    }
}
