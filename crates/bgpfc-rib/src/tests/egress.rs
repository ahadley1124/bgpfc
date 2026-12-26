//! Origin validation on export (RFC 8893): by the origin a route leaves
//! with, and again when the validation data changes.

use std::collections::BTreeMap;

use bgpfc_rpki::Enforcement;
use proptest::prelude::*;

use super::nexthop::{all, vrps};
use super::*;
use crate::{Egress, Imported, LocalAs, Network, Origination, Policies, Verdict};

/// Export policy that takes private ASNs out of the path, and then keeps
/// back what is Invalid.
struct Strict;

impl Policies for Strict {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        Verdict::Accept.into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        panic!("asked without what validates the route")
    }

    fn export_validated(
        &self,
        to: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        egress: &Egress<'_>,
    ) -> Verdict {
        let mut a = attrs.unpack();
        a.as_path = a.as_path.without_private(false, None, to.remote_as);
        if egress.state(a.as_path.by_ref()) == RovState::Invalid {
            Verdict::Reject
        } else {
            Verdict::Modified(a.into())
        }
    }

    fn export_reads_rov(&self, _: &PeerInfo) -> bool {
        true
    }
}

const NETS: [&str; 3] = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
/// The AS we were in, which the last peer still knows (RFC 7705).
const OLD: u32 = 2000;

/// AS 1000, which sends routes, and two more: one knows us by our AS, one by
/// the old one.
fn peers() -> [PeerInfo; 3] {
    let mut all = [
        peer("10.0.0.1", 1000, 1),
        peer("10.0.0.2", 1001, 2),
        peer("10.0.0.3", 1002, 3),
    ];
    all[2].options.local_as = Some(LocalAs {
        asn: Asn(OLD),
        prepend_inbound: false,
        replace: true,
    });
    for p in &mut all {
        p.advertisement_interval = Duration::ZERO;
    }
    all
}

fn rib() -> Rib {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Strict));
    rib.set_enforcement(Enforcement::Off, now(), &mut Vec::new());
    for p in peers() {
        outputs(|o| rib.peer_up(p, now(), o));
    }
    rib
}

/// What the second and the third peer have, by prefix, the origin included.
type Views = [BTreeMap<Prefix, Option<Asn>>; 2];

fn follow(views: &mut Views, out: &[Output]) {
    for (view, to) in views.iter_mut().zip(&peers()[1..]) {
        for m in sends(out, to.addr)
            .into_iter()
            .flat_map(|m| decode_sent(m, to))
        {
            for p in &m.withdrawn {
                assert!(view.remove(p).is_some(), "{} never had {p}", to.addr);
            }
            let Some(next_hop) = m.next_hop() else {
                continue;
            };
            let a = PathAttrs::from_update(&m, NextHop::Ipv4(next_hop));
            let origin = a.as_path.asns().last();
            view.extend(m.nlri.iter().map(|p| (*p, origin)));
        }
    }
}

/// A private AS taken off, our own route, and one under the old AS: each is
/// judged by the origin the neighbor sees, whatever it was here.
#[test]
fn a_route_is_validated_as_it_leaves() {
    let mut rib = rib();
    let mut views = Views::default();
    // Valid as received, from a private AS.
    let set = [(NETS[0], 24, 64_512), (NETS[1], 24, LOCAL_AS.0)];
    outputs(|o| rib.validation_changed(all(vrps(&set)), now(), o));
    let a = attrs(&[1000, 64_512], "10.0.0.1");
    let from = ip("10.0.0.1");
    let out = outputs(|o| rib.update(from, &announce(&[NETS[0]], &a), now(), o));
    follow(&mut views, &out);
    let own = Origination {
        networks: [(p(NETS[1]), Network::default())].into(),
        ..Origination::default()
    };
    follow(&mut views, &outputs(|o| rib.set_origination(own, now(), o)));
    // The one leaves with 1000 as its origin, the other as ours or OLD's.
    let ours = BTreeMap::from([(p(NETS[1]), Some(LOCAL_AS))]);
    assert_eq!(views, [ours, BTreeMap::new()]);
    // RFC 8893 §4: what was not sent, and why.
    let refused: Vec<_> = (rib.refused_after(ip("10.0.0.3"), V4, None))
        .map(|(prefix, r, _)| (prefix, r.rov))
        .collect();
    assert_eq!(
        refused,
        [(p(NETS[0]), RovState::Valid), (p(NETS[1]), RovState::Valid)]
    );
    // A ROA for what leaves moves no route here, and lets it go.
    let set = [
        (NETS[0], 24, 64_512),
        (NETS[0], 24, 1000),
        (NETS[1], 24, OLD),
    ];
    let out = outputs(|o| rib.validation_changed(all(vrps(&set)), now(), o));
    assert_eq!(fib(&out), []);
    follow(&mut views, &out);
    let first = (p(NETS[0]), Some(Asn(1000)));
    assert_eq!(views[0], BTreeMap::from([first]));
    assert_eq!(
        views[1],
        BTreeMap::from([first, (p(NETS[1]), Some(Asn(OLD)))])
    );
}

proptest! {
    /// Whatever VRPs and routes come in whatever order, the peers end with
    /// what they would have been sent under the last VRPs alone.
    #[test]
    fn what_is_sent_is_what_the_last_data_allows(
        steps in proptest::collection::vec(
            (any::<bool>(), 0usize..3, 0usize..4, 0u8..8), 1..24),
    ) {
        let paths: [&[u32]; 4] = [&[1000], &[1000, 64_512], &[1000, 1003], &[]];
        let origins = [1000, 64_512, 1003];
        let from = ip("10.0.0.1");
        let mut rib = rib();
        let mut views = Views::default();
        let mut routes: BTreeMap<usize, usize> = BTreeMap::new();
        let mut set: Vec<(&str, u8, u32)> = Vec::new();
        let send = |rib: &mut Rib, net: usize, path: usize| {
            let update = if paths[path].is_empty() {
                withdraw(&[NETS[net]])
            } else {
                announce(&[NETS[net]], &attrs(paths[path], "10.0.0.1"))
            };
            outputs(|o| rib.update(from, &update, now(), o))
        };
        for (route, net, path, mask) in steps {
            let out = if route {
                routes.insert(net, path);
                send(&mut rib, net, path)
            } else {
                set.retain(|(n, ..)| *n != NETS[net]);
                set.extend(
                    (0..origins.len())
                        .filter(|i| mask & (1 << i) != 0)
                        .map(|i| (NETS[net], 24, origins[i])),
                );
                outputs(|o| rib.validation_changed(all(vrps(&set)), now(), o))
            };
            follow(&mut views, &out);
        }
        let mut fresh = self::rib();
        let mut want = Views::default();
        outputs(|o| fresh.validation_changed(all(vrps(&set)), now(), o));
        for (net, path) in routes {
            follow(&mut want, &send(&mut fresh, net, path));
        }
        prop_assert_eq!(views, want);
    }
}
